import { Hono, type Context } from "hono";
import type { z } from "zod";
import { ApiError } from "../application/ports";
import type { Installation, PremiumService } from "../application/premium";
import type { D1Store } from "../infrastructure/persistence/d1";
import { b64, digest, importP256, randomId, unb64, utf8, type SecretProtection } from "../infrastructure/security/crypto";
import type { RecoveryService } from "../application/recovery";
import { integrityHash } from "../infrastructure/security/integrity";
import { PACKAGE } from "../domain/premium";
import * as schema from "./schemas";

export interface Services {
  store: D1Store;
  premium: PremiumService;
  protection: SecretProtection;
  verifyPush: (authorization?: string) => Promise<void>;
  subscription: string | undefined;
  now: () => number;
  recovery?: RecoveryService;
  migration?: { step(): Promise<void> };
  integrity?: { verify(token: string | undefined, expected: string, requestId: string): Promise<void> };
}

type Action = z.infer<typeof schema.registration>["action"] | z.infer<typeof schema.premiumDevice>["action"] | "verify";
type ApiEnv = {
  Bindings: { bindings?: { APP_ENV: string } };
  Variables: { requestId: string; action?: Action };
};
const diagnosticPaths = new Set(["/v1/installations/register", "/v1/premium/devices", "/v1/billing/google/verify"]);
type ApiContext = Context<ApiEnv>;
const maxBody = 16_384;
const hour = (now: number) => Math.floor(now / 3600) * 3600;

async function readBody(c: ApiContext) {
  if (c.req.header("content-type")?.split(";")[0].trim().toLowerCase() !== "application/json") {
    throw new ApiError(415, "content_type");
  }
  if (Number(c.req.header("content-length")) > maxBody) throw new ApiError(413, "body_too_large");
  const reader = c.req.raw.body?.getReader();
  if (!reader) throw new ApiError(400, "invalid_json");
  const buffer = new Uint8Array(maxBody);
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (length + value.byteLength > maxBody) {
        await reader.cancel();
        throw new ApiError(413, "body_too_large");
      }
      buffer.set(value, length);
      length += value.byteLength;
    }
    const bytes = buffer.subarray(0, length);
    return { bytes, value: JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes)) as unknown };
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(400, "invalid_json");
  } finally {
    reader.releaseLock();
  }
}

function parse<T>(validator: z.ZodType<T>, input: unknown) {
  const parsed = validator.safeParse(input);
  if (!parsed.success) throw new ApiError(400, "invalid_request");
  return parsed.data;
}

async function authenticate(c: ApiContext, services: Services, body: Uint8Array<ArrayBuffer>, registering?: Installation, requireIntegrity = false) {
  const parsed = schema.auth.safeParse({
    installationId: c.req.header("x-gestiora-installation"),
    nonce: c.req.header("x-gestiora-nonce"),
    signature: c.req.header("x-gestiora-signature"),
  });
  const denied = new ApiError(401, "installation_proof");
  if (!parsed.success) throw denied;
  const { installationId, nonce, signature } = parsed.data;
  const installation = registering ?? await services.store.installation(installationId);
  if (!installation || installation.id !== installationId) throw denied;
  const bodyHash = b64(new Uint8Array(await crypto.subtle.digest("SHA-256", body)));
  const msg = ["GESTIORA-PROOF-V1", "POST", c.req.path, installationId, nonce, bodyHash].join("\n");
  try {
    const key = await importP256(installation.x, installation.y);
    const valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, unb64(signature), utf8(msg));
    if (!valid) throw denied;
  } catch {
    throw denied;
  }

  const now = services.now();
  if (!await services.store.consumeChallenge(nonce, installationId, now)) throw denied;
  await services.store.limit("installation:" + installationId, hour(now), 60);
  if (requireIntegrity && services.integrity) {
    const expected = await integrityHash(c.req.path, installationId, nonce, bodyHash);
    await services.integrity.verify(c.req.header("x-gestiora-integrity"), expected, c.get("requestId"));
  }
  return installation;
}

async function ipLimit(c: ApiContext, services: Services, purpose: string, maximum: number) {
  const address = c.req.header("cf-connecting-ip") ?? "unknown";
  const window = hour(services.now());
  const key = await services.protection.hash("rate", purpose + ":" + window + ":" + address);
  await services.store.limit(key, window, maximum);
}

export function buildApi(resolve: (c: ApiContext) => Services) {
  const app = new Hono<ApiEnv>();
  app.use("*", async (c, next) => {
    const requestId = crypto.randomUUID();
    c.set("requestId", requestId);
    c.header("x-request-id", requestId);
    c.header("cache-control", "no-store");
    await next();
    if (c.env?.bindings?.APP_ENV === "sandbox" && c.req.method === "POST" && diagnosticPaths.has(c.req.path)) {
      console.info(JSON.stringify({
        event: "play_integrity_request", requestId, path: c.req.path, action: c.get("action"), status: c.res.status,
      }));
    }
  });
  app.get("/health", c => c.json({ v: 1, status: "ok" }));
  app.notFound(c => c.json({ v: 1, error: "not_found", requestId: c.get("requestId") }, 404));
  app.onError((error, c) => {
    const requestId = c.get("requestId");
    const status = error instanceof ApiError ? error.status : 503;
    const code = error instanceof ApiError ? error.code : "service_unavailable";
    if (status >= 500) console.warn(JSON.stringify({ event: "request_unavailable", requestId, code }));
    return c.json(status === 503
      ? { v: 1, result: "Unavailable", code, requestId }
      : { v: 1, error: code, requestId }, status);
  });

  app.post("/v1/installations/register", async c => {
    const services = resolve(c);
    await ipLimit(c, services, "register", 150);
    const body = await readBody(c);
    const request = parse(schema.registration, body.value);
    c.set("action", request.action);
    const now = services.now();
    if (request.action === "challenge") {
      const nonce = randomId();
      await services.store.challenge(nonce, request.installationId, now + 120);
      return c.json({ v: 1, nonce, expiresAt: now + 120 });
    }
    const { x, y } = request.publicKey;
    const id = await digest(JSON.stringify({ crv: "P-256", kty: "EC", x, y }));
    const installation = { id, x, y, play_owner: await services.protection.hash("play_owner", id) };
    await authenticate(c, services, body.bytes, installation, request.action === "register");
    const saved = await services.store.register(installation, now);
    if (!saved) throw new ApiError(503, "installation_unavailable");
    return c.json({ v: 1, installationId: saved.id, ...(!services.recovery && { playAccountBinding: saved.play_owner }) });
  });

  app.post("/v1/billing/google/verify", async c => {
    const services = resolve(c);
    await ipLimit(c, services, "verify", 120);
    const body = await readBody(c);
    const request = parse(schema.verify, body.value);
    c.set("action", "verify");
    services.premium.requireBilling();
    const installation = await authenticate(c, services, body.bytes, undefined, true);
    return c.json(await services.premium.verify(installation, request.productId, request.purchaseToken,
      request.autoRestore === true && !!services.integrity));
  });

  app.post("/v1/premium/devices", async c => {
    const services = resolve(c);
    services.premium.requireBilling();
    if (!services.recovery) throw new ApiError(503, "configuration_unavailable");
    await ipLimit(c, services, "devices", 45);
    const body = await readBody(c);
    const request = parse(schema.premiumDevice, body.value);
    c.set("action", request.action);
    const installation = await authenticate(c, services, body.bytes, undefined, request.action !== "list");
    if (request.action === "restore") await services.store.limit("restore:" + installation.id, hour(services.now()), 8);
    const fingerprint = b64(new Uint8Array(await crypto.subtle.digest("SHA-256", body.bytes)));
    return c.json(await services.recovery.execute(installation, request, fingerprint));
  });

  app.post("/v1/premium/refresh", async c => {
    const services = resolve(c);
    await ipLimit(c, services, "refresh", 150);
    const body = await readBody(c);
    parse(schema.refresh, body.value);
    return c.json(await services.premium.refresh(await authenticate(c, services, body.bytes)));
  });

  app.post("/v1/review/activate", async c => {
    const services = resolve(c);
    await ipLimit(c, services, "review", 10);
    const body = await readBody(c);
    const request = parse(schema.review, body.value);
    const installation = await authenticate(c, services, body.bytes);
    await services.store.limit("review:" + installation.id, hour(services.now()), 5);
    return c.json(await services.premium.activateReview(installation, request.code));
  });

  app.post("/v1/billing/google/notifications", async c => {
    const services = resolve(c);
    await services.verifyPush(c.req.header("authorization"));
    const body = await readBody(c);
    const { message, subscription } = parse(schema.push, body.value);
    if (subscription !== services.subscription) throw new ApiError(401, "push_unauthorized");
    let data: unknown;
    try {
      data = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(Uint8Array.from(atob(message.data), c => c.charCodeAt(0))));
    } catch {
      throw new ApiError(400, "invalid_notification");
    }
    const notice = parse(schema.notification, data);
    if (notice.packageName !== PACKAGE) throw new ApiError(400, "invalid_package");
    const token = notice.subscriptionNotification?.purchaseToken ??
      (notice.voidedPurchaseNotification?.productType === 1 ? notice.voidedPurchaseNotification.purchaseToken : undefined);
    if (notice.pendingRefundReviewNotification) {
      const refund = notice.pendingRefundReviewNotification;
      await services.premium.queueNotification(message.messageId, refund.pendingRefundToken, {
        type: "manual_refund_review", time: notice.eventTimeMillis, order: refund.orderId, refund: refund.refundReason,
      });
      console.warn(JSON.stringify({ event: "play_refund_review_pending", requestId: c.get("requestId") }));
    }
    if (token) await services.premium.queueNotification(message.messageId, token, {
      type: notice.subscriptionNotification ? "subscription:" + notice.subscriptionNotification.notificationType : "voided",
      time: notice.eventTimeMillis, order: notice.voidedPurchaseNotification?.orderId,
      refund: notice.voidedPurchaseNotification?.refundType,
    });
    return c.body(null, 204);
  });
  return app;
}
