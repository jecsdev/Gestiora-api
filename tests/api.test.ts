import { readFile } from "node:fs/promises";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { getPlatformProxy, type PlatformProxy } from "wrangler";
import { RecoveryService } from "../src/application/recovery";
import { KeyMigration } from "../src/infrastructure/persistence/key-migration";
import { RecoveryStore } from "../src/infrastructure/persistence/recovery";
import { integrityHash } from "../src/infrastructure/security/integrity";
import { randomId } from "../src/infrastructure/security/crypto";
import { PremiumService } from "../src/application/premium";
import { PACKAGE, PRODUCT, type Subscription } from "../src/domain/premium";
import { D1Store } from "../src/infrastructure/persistence/d1";
import { b64, decode, digest, SecretProtection, unb64, utf8 } from "../src/infrastructure/security/crypto";
import { EntitlementSigner } from "../src/infrastructure/security/signing";
import { buildApi } from "../src/presentation/api";
import { ApiError } from "../src/application/ports";

let proxy: PlatformProxy<{ DB: D1Database }>;
let store: D1Store;
let signer: EntitlementSigner;
let now = 1_790_000_000;
const clock = () => now;
const secret = (n: number) => b64(new Uint8Array(32).fill(n));
const protection = new SecretProtection(secret(1), secret(2));
const provider = new Map<string, Subscription>();
const get = vi.fn(async (token: string) => provider.get(token) ?? null);
const ack = vi.fn(async (token: string) => {
  const purchase = provider.get(token);
  if (purchase) purchase.acknowledged = true;
});
const subscription = "projects/fixture/subscriptions/gestiora";

beforeAll(async () => {
  proxy = await getPlatformProxy({ persist: false, remoteBindings: false, envFiles: [] });
  for (const file of ["0001_premium", "0002_premium_recovery", "0003_billing_jobs", "0004_provisional_holders", "0005_automatic_restore"]) {
    const migration = await readFile("migrations/" + file + ".sql", "utf8");
    await proxy.env.DB.batch(migration.split(";").map(v => v.trim()).filter(Boolean).map(v => proxy.env.DB.prepare(v)));
  }
  store = new D1Store(proxy.env.DB);
  const signing = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  signer = new EntitlementSigner({ environment: "production", issuer: "https://fixture.invalid", kid: "v1", privateJwk: JSON.stringify(await crypto.subtle.exportKey("jwk", signing.privateKey)) });
}, 30_000);

afterAll(async () => { await proxy?.dispose(); });

function build(mode: "commercial" | "license_test" | "disabled" = "commercial", signing = signer) {
  const premium = new PremiumService(store, { get, acknowledge: ack }, protection, signing, mode, clock);
  return { premium, app: buildApi(() => ({
    store, premium, protection, now: clock, subscription,
    verifyPush: async value => { if (value !== "Bearer fixture") throw new ApiError(401, "push_unauthorized"); },
  })) };
}

type App = ReturnType<typeof build>["app"];
type Post = Awaited<ReturnType<typeof client>>["post"];

async function client(app: App, address: string, review = false, environment = "production") {
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const { x, y } = await crypto.subtle.exportKey("jwk", keys.publicKey) as JsonWebKey;
  const id = await digest(JSON.stringify({ crv: "P-256", kty: "EC", x, y }));
  const registration = "/v1/installations/register";
  const request = (path: string, body: string, extra: Record<string, string> = {}) => app.request(path, {
    method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": address, ...extra }, body,
  }, { bindings: { APP_ENV: environment } });
  async function challenge() {
    const res = await request(registration, JSON.stringify({ v: 1, action: "challenge", installationId: id }));
    expect(res.status).toBe(200);
    return (await res.json() as { nonce: string }).nonce;
  }
  const post = async (path: string, payload: object, options: { nonce?: string; sendPath?: string; modifyBody?: string; denyIntegrity?: boolean } = {}) => {
    const nonce = options.nonce ?? await challenge();
    const body = JSON.stringify({ v: 1, ...payload });
    const msg = ["GESTIORA-PROOF-V1", "POST", path, id, nonce, await digest(body)].join("\n");
    const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, utf8(msg));
    return request(options.sendPath ?? path, options.modifyBody ?? body, {
      "x-gestiora-integrity": options.denyIntegrity ? "incorrect" : await integrityHash(path, id, nonce, await digest(body)),
      "x-gestiora-installation": id, "x-gestiora-nonce": nonce, "x-gestiora-signature": b64(new Uint8Array(signature)),
    });
  };
  const result = await post(registration, { action: review ? "register_review" : "register", publicKey: { kty: "EC", crv: "P-256", x, y } });
  expect(result.status).toBe(200);
  const identity = await result.json() as { playAccountBinding: string };
  return { id, owner: identity.playAccountBinding, post, challenge };
}

const verify = (post: Post, token: string) => post("/v1/billing/google/verify", { productId: PRODUCT, purchaseToken: token });
const refresh = "/v1/premium/refresh";
const newPurchase = (owner?: string): Subscription => ({
  state: "ACTIVE", start: now - 5, acknowledged: false, test: false, owner,
  items: [{ product: PRODUCT, plan: "monthly", kind: "renewing", expiry: now + 7 * 86400 }],
});

it("rejects replay, altered bodies, wrong routes and expired challenges", async () => {
  const { app } = build();
  const device = await client(app, "192.0.2.1");
  const nonce = await device.challenge();
  const replayed = await Promise.all([device.post(refresh, {}, { nonce }), device.post(refresh, {}, { nonce })]);
  expect(replayed.map(res => res.status).sort()).toEqual([200, 401]);
  expect((await device.post(refresh, {}, { modifyBody: '{ "v": 1 }' })).status).toBe(401);
  expect((await device.post("/wrong-path", {}, { sendPath: refresh })).status).toBe(401);
  const stale = await device.challenge();
  now += 121;
  expect((await device.post(refresh, {}, { nonce: stale })).status).toBe(401);
});

it("binds a purchase, stores it encrypted and retries failed acknowledgment durably", { timeout: 15_000 }, async () => {
  const { app, premium } = build();
  const device = await client(app, "192.0.2.2");
  const other = await client(app, "192.0.2.3");
  const token = "fixture-replay-token";
  provider.set(token, newPurchase(device.owner));
  expect(await (await verify(other.post, token)).json()).toMatchObject({ result: "Rejected", code: "purchase_binding" });
  expect(await (await verify(device.post, token)).json()).toMatchObject({ result: "Verified" });
  expect(await (await verify(device.post, token)).json()).toMatchObject({ result: "Verified" });
  const id = await protection.hash("purchase", token);
  const record = await store.purchase(id);
  expect(record?.sealed_token).not.toContain(token);
  expect(await protection.decrypt(record!.sealed_token, id)).toBe(token);
  expect((await store.ack(id))?.attempts).toBe(0);
  ack.mockRejectedValueOnce(new Error("fixture_timeout"));
  await premium.scheduled();
  expect((await store.ack(id))?.attempts).toBe(1);
  now += 61;
  await premium.scheduled();
  expect(await store.ack(id)).toBeNull();
  expect(provider.get(token)?.acknowledged).toBe(true);
  expect(await (await verify(other.post, token)).json()).toMatchObject({ code: "purchase_binding" });
  get.mockRejectedValueOnce(new Error("provider_timeout"));
  const unavailable = await verify(device.post, token);
  expect(unavailable.status).toBe(503);
  expect(await unavailable.json()).toMatchObject({ result: "Unavailable" });
});

it("preserves the predecessor during pending replacement and reconciles deduplicated, out-of-order RTDN", { timeout: 15_000 }, async () => {
  const { app, premium } = build();
  const device = await client(app, "192.0.2.4");
  const old = "fixture-old", newer = "fixture-new";
  provider.set(old, { ...newPurchase(device.owner), acknowledged: true });
  provider.set(newer, { ...newPurchase(), state: "PENDING", linkedToken: old });
  expect(await (await verify(device.post, old)).json()).toMatchObject({ result: "Verified" });
  expect(await (await verify(device.post, newer)).json()).toMatchObject({ result: "Rejected" });
  expect(await (await device.post(refresh, {})).json()).toMatchObject({ result: "Verified" });

  const push = (id: string, token: string, eventTimeMillis: string, authenticated = true) => app.request("/v1/billing/google/notifications", {
    method: "POST", headers: { "content-type": "application/json", authorization: authenticated ? "Bearer fixture" : "Bearer wrong" },
    body: JSON.stringify({ subscription, message: { messageId: id, data: btoa(JSON.stringify({
      packageName: PACKAGE, eventTimeMillis, subscriptionNotification: { purchaseToken: token, notificationType: 2 },
    })) } }),
  });
  expect((await push("98", old, "5000", false)).status).toBe(401);
  provider.get(old)!.state = "EXPIRED";
  provider.get(newer)!.state = "ACTIVE";
  expect((await push("99", old, "5000")).status).toBe(204);
  expect((await push("99", old, "5000")).status).toBe(204);
  expect((await push("100", newer, "4000")).status).toBe(204);
  const countBefore = get.mock.calls.length;
  await premium.scheduled();
  expect(get.mock.calls.slice(countBefore).map(([token]) => token)).toEqual([old, newer]);
  expect(await (await device.post(refresh, {})).json()).toMatchObject({ result: "Verified" });
  const oldId = await protection.hash("purchase", old);
  expect((await store.purchase(oldId))?.active).toBe(0);
  provider.get(old)!.state = "CANCELED";
  expect(await (await verify(device.post, old)).json()).toMatchObject({ result: "Rejected", code: "purchase_replaced" });
  const revocations = await proxy.env.DB.prepare("SELECT COUNT(*) AS n FROM entitlements WHERE purchase_id = ? AND revoked_at IS NOT NULL").bind(oldId).first<{ n: number }>();
  expect(revocations?.n).toBeGreaterThan(0);
});

it("rejects test purchases in production and honors revocable review grants", async () => {
  const { app } = build();
  const device = await client(app, "192.0.2.5");
  provider.set("fixture-test", { ...newPurchase(device.owner), test: true });
  expect(await (await verify(device.post, "fixture-test")).json()).toMatchObject({ code: "test_purchase" });
  const reviewCode = "fixture-review-code-opaque-1234";
  const code = await protection.hash("review", reviewCode);
  await proxy.env.DB.prepare("INSERT INTO review_codes VALUES (?, ?, NULL)").bind(code, now + 5 * 86400).run();
  expect(await (await device.post("/v1/review/activate", { code: "incorrect-code-long-enough" })).json()).toMatchObject({ code: "review_unavailable" });
  const result = await (await device.post("/v1/review/activate", { code: reviewCode })).json() as { entitlement: string; expiresAt: number };
  const claims = JSON.parse(decode(unb64(result.entitlement.split(".")[1])));
  expect(claims).toMatchObject({ source: "AuthorizedReview", sub: device.id, exp: now + 86400 });
  expect(await (await device.post(refresh, {})).json()).toMatchObject({ result: "Verified" });
  await proxy.env.DB.prepare("UPDATE review_codes SET revoked_at = ? WHERE code_hash = ?").bind(now, code).run();
  expect(await (await device.post(refresh, {})).json()).toMatchObject({ result: "Rejected" });
});

it("isolates test purchases and disables checkout in the local profile", async () => {
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const sandbox = new EntitlementSigner({
    environment: "sandbox", issuer: "https://sandbox.fixture.invalid", kid: "test-v1",
    privateJwk: JSON.stringify(await crypto.subtle.exportKey("jwk", keys.privateKey)),
  });
  const test = build("license_test", sandbox);
  const disabled = build("disabled", sandbox);
  const device = await client(test.app, "192.0.2.6");
  const blocked = await client(disabled.app, "192.0.2.7");
  provider.set("fixture-commerce", newPurchase(device.owner));
  provider.set("fixture-license", { ...newPurchase(device.owner), test: true });
  expect(await (await verify(blocked.post, "fixture-commerce")).json()).toMatchObject({ result: "Unavailable", code: "billing_disabled" });
  expect(await (await verify(device.post, "fixture-commerce")).json()).toMatchObject({ result: "Rejected", code: "commercial_disabled" });
  const allowed = await (await verify(device.post, "fixture-license")).json() as { entitlement: string };
  expect(JSON.parse(decode(unb64(allowed.entitlement.split(".")[1])))).toMatchObject({ env: "sandbox", test: true });
});

it("bounds bodies, applies atomic rate limits and keeps health independent", async () => {
  const { app } = build();
  expect(await (await app.request("/health")).json()).toEqual({ v: 1, status: "ok" });
  const res = await app.request(refresh, { method: "POST", body: " ".repeat(17_000), headers: { "content-type": "application/json" } });
  expect(res.status).toBe(413);
  expect(res.headers.get("x-request-id")).toBeTruthy();
  await store.limit("fixture", now, 1);
  await expect(store.limit("fixture", now, 1)).rejects.toMatchObject({ status: 429 });
});

function phase2(protect = protection, mode: "commercial" | "sales_paused" = "commercial") {
  const phaseStore = new D1Store(proxy.env.DB, true);
  const recoveryStore = new RecoveryStore(proxy.env.DB);
  const checkIntegrity = vi.fn(async (token: string | undefined, expected: string) => {
    if (token !== expected) throw new ApiError(403, "integrity_denied");
  });
  const premium = new PremiumService(phaseStore, { get, acknowledge: ack }, protect, signer, mode, clock, recoveryStore);
  const recovery = new RecoveryService(recoveryStore, premium, clock, {
    random: randomId, digest, recoveryCode: value => protection.hash("test-recovery", value),
  });
  const app = buildApi(() => ({
    store: phaseStore, premium, protection: protect, now: clock, subscription, recovery, integrity: { verify: checkIntegrity },
    verifyPush: async value => { if (value !== "Bearer fixture") throw new ApiError(401, "push_unauthorized"); },
  }));
  return { app, premium, phaseStore, checkIntegrity };
}

const devicesPath = "/v1/premium/devices";
type TestDevice = Awaited<ReturnType<typeof client>>;
const command = (device: TestDevice, action: string, args: object = {}) => device.post(devicesPath, { action, ...args });
const prepare = async (device: TestDevice) => (await (await command(device, "prepare")).json() as { playAccountBinding: string }).playAccountBinding;
const codeFor = async (device: TestDevice) =>
  (await (await command(device, "rotate_code", { operationId: randomId() })).json() as { recoveryCode: string }).recoveryCode;
const shape = (body: unknown) => body as { result?: string; recoveryCode?: string; challenge?: string; code?: string };

it.each(["sandbox", "production"])("correlates validated requests only in sandbox (%s)", async environment => {
  const { app, checkIntegrity } = phase2();
  const info = vi.spyOn(console, "info").mockImplementation(() => {});
  try {
    const device = await client(app, "192.0.2.110", false, environment);
    const denied = await device.post(devicesPath, { action: "prepare" }, { denyIntegrity: true });
    const requestId = denied.headers.get("x-request-id");
    expect(denied.status).toBe(403);
    expect(await denied.json()).toEqual({ v: 1, error: "integrity_denied", requestId });
    expect(checkIntegrity).toHaveBeenLastCalledWith("incorrect", expect.any(String), requestId);
    await device.post(devicesPath, { action: "unsafe-input" });
    if (environment === "production") {
      expect(info).not.toHaveBeenCalled();
      return;
    }
    const rows = info.mock.calls.map(([line]) => JSON.parse(line));
    const registration = "/v1/installations/register";
    const row = (path: string, status: number, action?: string) => ({
      event: "play_integrity_request", requestId: expect.any(String), path, status, ...(action && { action }),
    });
    expect(rows).toEqual([
      row(registration, 200, "challenge"), row(registration, 200, "register"),
      row(registration, 200, "challenge"), { ...row(devicesPath, 403, "prepare"), requestId },
      row(registration, 200, "challenge"), row(devicesPath, 400),
    ]);
    expect(new Set(rows.map(r => r.requestId)).size).toBe(rows.length);
  } finally {
    info.mockRestore();
  }
});

it("does not prepare a commercial holder at registration and requires bound Integrity for checkout", async () => {
  const { app, checkIntegrity } = phase2();
  const device = await client(app, "192.0.2.20");
  expect(device.owner).toBeUndefined();
  expect((await proxy.env.DB.prepare("SELECT id FROM premium_holders WHERE anchor = ?").bind(device.id).first())).toBeNull();
  const denied = await device.post(devicesPath, { action: "prepare" }, { denyIntegrity: true });
  expect(denied.status).toBe(403);
  const binding = await prepare(device);
  expect(binding).toBeTruthy();
  expect(await prepare(device)).toBe(binding);
  expect(binding).not.toBe(await protection.hash("play_owner", device.id));
  const checks = checkIntegrity.mock.calls.length;
  await device.post(refresh, {});
  expect(checkIntegrity).toHaveBeenCalledTimes(checks);
});

it("observes distinct commercial activations without blocking or logging identifiers", { timeout: 30000 }, async () => {
  const { app, phaseStore } = phase2();
  const owner = await client(app, "192.0.2.91");
  const token = "fixture-observe";
  provider.set(token, newPurchase(await prepare(owner)));
  await verify(owner.post, token);
  const db = proxy.env.DB;
  const purchase = await db.prepare("SELECT id FROM purchases WHERE installation_id = ?").bind(owner.id).first<string>("id");
  const access = new RecoveryStore(db);
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  try {
    const activate = async (time: number) => {
      const key = randomId();
      await db.prepare("INSERT INTO installations (id,x,y,play_owner,created_at,seen_at) VALUES (?, 'x','y',?,?,?)")
        .bind(key, randomId(), time, time).run();
      expect(await access.grantAccess(key, owner.id, purchase!, time)).toBe(true);
      const issue = () => phaseStore.entitlement(randomId(), key, purchase, null, time + 60, time);
      await Promise.all([issue(), issue()]);
    };
    for (let i = 0; i < 20; i++) await activate(now);
    expect(warn.mock.calls).toEqual([
      [JSON.stringify({ event: "premium_activation_spike", mode: "observe", threshold: 5, windowSeconds: 86400 })],
      [JSON.stringify({ event: "premium_activation_spike", mode: "observe", threshold: 20, windowSeconds: 3600 })],
    ]);
    for (let i = 0; i < 5; i++) await activate(now + 86400);
    expect(warn.mock.calls).toHaveLength(3);
    expect(warn.mock.calls[2]).toEqual(warn.mock.calls[0]);
  } finally {
    warn.mockRestore();
  }
});

it("restores access only, allows a fourth installation, authorizes promotion and respects revocation", { timeout: 20_000 }, async () => {
  const { app } = phase2();
  const [owner, phone, tablet, extra] = await Promise.all([81, 82, 83, 84].map(i => client(app, "192.0.2." + i)));
  const token = "fixture-auto";
  const binding = await prepare(owner);
  provider.set(token, newPurchase(binding));
  await verify(owner.post, token);
  const auto = async (device: TestDevice, purchaseToken = token) => shape(await (await device.post(
    "/v1/billing/google/verify", { productId: PRODUCT, purchaseToken, autoRestore: true })).json());
  expect((await auto(phone)).result).toBe("Verified");
  expect((await auto(phone)).result).toBe("Verified");
  expect(await (await phone.post(refresh, {})).json()).toMatchObject({ result: "Verified" });
  for (const [action, args] of [
    ["prepare", {}], ["list", {}], ["pair", { targetInstallation: extra.id, operationId: randomId() }],
    ["rotate_code", { operationId: randomId() }], ["revoke_code", { operationId: randomId() }],
    ["revoke_device", { targetInstallation: owner.id }],
  ] as const) expect((await command(phone, action, args)).status).toBe(403);
  expect((await auto(tablet)).result).toBe("Verified");
  expect((await auto(extra)).result).toBe("Verified");
  expect((await command(owner, "revoke_device", { targetInstallation: owner.id })).status).toBe(409);
  expect(await (await command(owner, "list")).json()).toMatchObject({ devices: expect.arrayContaining([
    { installationId: phone.id, authorizedAt: now, manager: false },
    { installationId: owner.id, authorizedAt: now, manager: true },
  ]) });
  expect((await command(phone, "restore", { operationId: randomId(), purchaseToken: token,
    authorization: { type: "code", code: await codeFor(owner) } })).status).toBe(200);
  expect((await command(phone, "revoke_device", { targetInstallation: tablet.id })).status).toBe(200);
  expect((await auto(tablet)).code).toBe("purchase_binding");
  expect((await auto(extra)).result).toBe("Verified");
  provider.get(token)!.state = "EXPIRED";
  provider.set("fixture-next-auto", newPurchase(binding));
  await verify(owner.post, "fixture-next-auto");
  expect(await (await extra.post(refresh, {})).json()).toMatchObject({ code: "no_entitlement" });
  expect((await auto(extra, "fixture-next-auto")).result).toBe("Verified");
});

it("restores through an authorized device, allows a fourth device and optionally replaces another", { timeout: 20_000 }, async () => {
  const { app } = phase2();
  const first = await client(app, "192.0.2.21");
  const second = await client(app, "192.0.2.22");
  const third = await client(app, "192.0.2.23");
  const fourth = await client(app, "192.0.2.24");
  const token = "fixture-phase2-pair";
  provider.set(token, newPurchase(await prepare(first)));
  expect(shape(await (await verify(first.post, token)).json()).result).toBe("Verified");
  expect(provider.get(token)?.acknowledged).toBe(true);
  expect(shape(await (await verify(second.post, token)).json()).code).toBe("purchase_binding");
  const pairing = async (target: TestDevice) => {
    const creation = { targetInstallation: target.id, operationId: randomId() };
    const challenge = shape(await (await command(first, "pair", creation)).json()).challenge;
    expect(shape(await (await command(first, "pair", creation)).json()).challenge).toBe(challenge);
    return { operationId: randomId(), purchaseToken: token, authorization: { type: "pairing", challenge } };
  };
  const secondRequest = await pairing(second);
  expect((await command(third, "restore", secondRequest)).status).toBe(403);
  expect(shape(await (await command(second, "restore", secondRequest)).json()).result).toBe("Verified");
  expect(shape(await (await command(second, "restore", secondRequest)).json()).result).toBe("Verified");
  expect((await command(second, "restore", { ...secondRequest, operationId: randomId() })).status).toBe(403);
  expect(shape(await (await command(third, "restore", await pairing(third))).json()).result).toBe("Verified");
  const fourthRequest = await pairing(fourth);
  expect((await command(fourth, "restore", fourthRequest)).status).toBe(200);
  const response = await command(fourth, "restore", { ...await pairing(fourth), replaceInstallation: second.id });
  expect(shape(await response.json()).result).toBe("Verified");
  expect(shape(await (await second.post(refresh, {})).json()).code).toBe("no_entitlement");
  expect(shape(await (await fourth.post(refresh, {})).json()).result).toBe("Verified");
  await command(fourth, "revoke_device", { targetInstallation: third.id });
  expect(shape(await (await third.post(refresh, {})).json()).code).toBe("no_entitlement");
});

it("consumes one recovery code across concurrent claims and returns the same rotated code on retry", { timeout: 20_000 }, async () => {
  const { app } = phase2();
  const first = await client(app, "192.0.2.25");
  const second = await client(app, "192.0.2.26");
  const third = await client(app, "192.0.2.27");
  const token = "fixture-phase2-code";
  provider.set(token, newPurchase(await prepare(first)));
  await verify(first.post, token);
  const old = await codeFor(first);
  expect(old).toHaveLength(43);
  const makeRequest = () => ({ operationId: randomId(), purchaseToken: token, authorization: { type: "code", code: old } });
  const requests = [makeRequest(), makeRequest()];
  const contenders = [second, third];
  const responses = await Promise.all(contenders.map((device, index) => command(device, "restore", requests[index])));
  const winner = responses.findIndex(response => response.ok);
  expect(winner).toBeGreaterThanOrEqual(0);
  expect(responses.filter(response => response.ok)).toHaveLength(1);
  const result = shape(await responses[winner].json());
  expect(result.recoveryCode).toHaveLength(43);
  expect(result.recoveryCode).not.toBe(old);
  expect(shape(await (await command(contenders[winner], "restore", requests[winner])).json()).recoveryCode).toBe(result.recoveryCode);
  const loser = contenders[1 - winner];
  expect((await command(loser, "restore", makeRequest())).status).toBe(403);
  await command(first, "revoke_code", { operationId: randomId() });
  expect((await command(loser, "restore", { ...makeRequest(), authorization: { type: "code", code: result.recoveryCode } })).status).toBe(403);
});

it("retries acknowledgment and binds an out-of-app resubscription after HMAC and AES rotation", { timeout: 20_000 }, async () => {
  const firstPhase = phase2();
  const device = await client(firstPhase.app, "192.0.2.28");
  const old = "fixture-phase2-expired";
  const original = newPurchase(await prepare(device));
  provider.set(old, original);
  ack.mockRejectedValueOnce(new Error("provider_fixture"));
  expect(shape(await (await verify(device.post, old)).json()).result).toBe("Verified");
  const originalId = await protection.hash("purchase", old);
  const job = await firstPhase.phaseStore.ack(originalId);
  expect(job?.attempts).toBe(1);
  now += 61;
  await firstPhase.premium.scheduled();
  expect(original.acknowledged).toBe(true);
  const rotated = new SecretProtection(secret(4), secret(5), { aesKid: "v2", previousAes: { v1: secret(1) }, previousHmac: secret(2) });
  const secondPhase = phase2(rotated);
  // Scheduler refreshes through the stored anchor without creating a fresh Android key.
  await secondPhase.premium.refresh((await secondPhase.phaseStore.installation(device.id))!);
  const alias = await rotated.hash("purchase", old);
  expect(await secondPhase.phaseStore.purchaseIdentity(alias, alias)).toBe(originalId);
  expect((await secondPhase.phaseStore.purchase(originalId))?.sealed_token).toMatch(/^v2\./);
  original.state = "EXPIRED";
  const next = "fixture-phase2-resubscribed";
  provider.set(next, { ...newPurchase(), expiredToken: old, expiredOwner: original.owner });
  await secondPhase.premium.queueNotification("98760", next, { type: "subscription:4", time: "1790000000000" });
  await secondPhase.premium.scheduled();
  expect(provider.get(next)?.acknowledged).toBe(true);
  expect((await secondPhase.phaseStore.purchase(await rotated.hash("purchase", next)))?.installation_id).toBe(device.id);
});
it("preserves unresolved jobs, deduplicates RTDN and never revives a superseded prepaid token", { timeout: 20_000 }, async () => {
  const { app, premium, phaseStore } = phase2();
  const device = await client(app, "192.0.2.30");
  const original = "fixture-phase2-prepaid";
  const next = "fixture-phase2-top-up";
  const unknown = "fixture-phase2-unbound";
  const prepaid = () => ({ ...newPurchase(), items: [{ product: PRODUCT, plan: "prepaid-1m", kind: "prepaid", expiry: now + 86400 }] });
  provider.set(original, { ...prepaid(), owner: await prepare(device) });
  provider.set(next, { ...prepaid(), linkedToken: original, state: "PENDING" });
  expect(shape(await (await verify(device.post, original)).json()).result).toBe("Verified");
  await premium.queueNotification("98770", next);
  await premium.queueNotification("98770", next);
  await premium.scheduled();
  expect(shape(await (await device.post(refresh, {})).json()).result).toBe("Verified");
  provider.get(next)!.state = "ACTIVE";
  await premium.queueNotification("98771", next);
  await premium.scheduled();
  expect(provider.get(next)?.acknowledged).toBe(true);
  await premium.queueNotification("98772", original, { type: "voided", order: "GPA.fixture", refund: 1 });
  await premium.scheduled();
  expect(shape(await (await verify(device.post, original)).json()).code).toBe("purchase_replaced");
  const voided = await proxy.env.DB.prepare("SELECT done, order_id, refund_type FROM notifications WHERE id = '98772'").first();
  expect(voided).toMatchObject({ done: 1, order_id: "GPA.fixture", refund_type: 1 });
  provider.set(unknown, newPurchase());
  await premium.queueNotification("98773", unknown);
  await premium.scheduled();
  await phaseStore.cleanup(now + 31 * 86400);
  expect(await proxy.env.DB.prepare("SELECT done, resolution FROM notifications WHERE id = '98773'").first())
    .toMatchObject({ done: 0, resolution: "purchase_binding" });
});

it("reindexes stored purchases and notifications before retiring former keys", { timeout: 20_000 }, async () => {
  const { app, premium } = phase2();
  const device = await client(app, "192.0.2.31");
  const token = "fixture-phase2-key-migration";
  provider.set(token, newPurchase(await prepare(device)));
  await verify(device.post, token);
  await premium.queueNotification("98774", "fixture-pending-refund-token", { type: "manual_refund_review", order: "GPA.fixture" });
  const rotated = new SecretProtection(secret(7), secret(8), { aesKid: "v3", previousAes: { v1: secret(1), v2: secret(4) }, previousHmac: secret(2) });
  const migration = new KeyMigration(proxy.env.DB, rotated, "fixture-rotation");
  for (let index = 0; index < 30; index++) await migration.step();
  const withoutOlder = new SecretProtection(secret(7), secret(8), { aesKid: "v3" });
  const { phaseStore } = phase2(withoutOlder);
  const alias = await withoutOlder.hash("purchase", token);
  const id = await phaseStore.purchaseIdentity(alias, alias);
  expect(id).toBe(await protection.hash("purchase", token));
  expect(await withoutOlder.decrypt((await phaseStore.purchase(id))!.sealed_token, id)).toBe(token);
  const manual = await proxy.env.DB.prepare("SELECT purchase_id, sealed_token, resolution FROM notifications WHERE id = '98774'")
    .first<{ purchase_id: string; sealed_token: string; resolution: string }>();
  expect(manual?.resolution).toBe("manual_refund_review");
  expect(await withoutOlder.decrypt(manual!.sealed_token, manual!.purchase_id)).toBe("fixture-pending-refund-token");
});
it("recovers after the database fails to record the grant following an atomic recovery", { timeout: 20_000 }, async () => {
  const { app, phaseStore } = phase2();
  const first = await client(app, "192.0.2.32");
  const second = await client(app, "192.0.2.33");
  const token = "fixture-phase2-grant-retry";
  provider.set(token, newPurchase(await prepare(first)));
  await verify(first.post, token);
  const code = await codeFor(first);
  const request = { operationId: randomId(), purchaseToken: token, authorization: { type: "code", code } };
  get.mockRejectedValueOnce(new Error("play_fixture_error"));
  expect((await command(second, "restore", request)).status).toBe(503);
  const fixture = vi.spyOn(phaseStore, "entitlement").mockRejectedValueOnce(new Error("d1_fixture_error"));
  expect((await command(second, "restore", request)).status).toBe(503);
  fixture.mockRestore();
  const retried = await command(second, "restore", request);
  expect(shape(await retried.json())).toMatchObject({ result: "Verified", recoveryCode: expect.any(String) });
});

it("lets reviewers register without Integrity and keeps commercial verification behind it", async () => {
  const { app, checkIntegrity } = phase2();
  const reviewer = await client(app, "192.0.2.34", true);
  expect(checkIntegrity).not.toHaveBeenCalled();
  const reviewCode = "phase2-review-code-encoded-fixture";
  await proxy.env.DB.prepare("INSERT INTO review_codes VALUES (?, ?, NULL)")
    .bind(await protection.hash("review", reviewCode), now + 86400).run();
  expect(shape(await (await reviewer.post("/v1/review/activate", { code: reviewCode })).json()).result).toBe("Verified");
  expect(checkIntegrity).not.toHaveBeenCalled();
  expect((await reviewer.post("/v1/billing/google/verify", { productId: PRODUCT, purchaseToken: "unused" },
    { denyIntegrity: true })).status).toBe(403);
});
it("fences job and purchase mutations when the holder lease is stale", async () => {
  const { app, phaseStore } = phase2();
  const device = await client(app, "192.0.2.35");
  const token = "fixture-phase2-stale-lease";
  provider.set(token, newPurchase(await prepare(device)));
  ack.mockRejectedValueOnce(new Error("ack_fixture_error"));
  await verify(device.post, token);
  const id = await protection.hash("purchase", token);
  const purchase = (await phaseStore.purchase(id))!;
  await expect(phaseStore.withPurchase(id, now, lease =>
    phaseStore.savePurchase({ ...purchase, active: 0 }, lease, null, "stale-holder-lease")))
    .rejects.toMatchObject({ code: "purchase_busy" });
  expect((await phaseStore.purchase(id))?.active).toBe(1);
  expect((await phaseStore.ack(id))?.attempts).toBe(1);
  await phaseStore.doneAck(id);
});

it("keeps an active device even on concurrent cross-revocations", { timeout: 20_000 }, async () => {
  const { app } = phase2();
  const a = await client(app, "192.0.2.61");
  const b = await client(app, "192.0.2.62");
  const token = "fixture-revoke-last";
  provider.set(token, newPurchase(await prepare(a)));
  await verify(a.post, token);
  const revoke = (from: TestDevice, target: TestDevice) => command(from, "revoke_device", { targetInstallation: target.id });
  expect((await revoke(a, a)).status).toBe(409);
  expect((await command(b, "restore", { operationId: randomId(), purchaseToken: token,
    authorization: { type: "code", code: await codeFor(a) } })).status).toBe(200);
  const results = await Promise.all([revoke(a, b), revoke(b, a)]);
  expect(results.filter(r => r.status === 200)).toHaveLength(1);
  const survivor = results[0].status === 200 ? a : b;
  expect((await revoke(survivor, survivor)).status).toBe(409);
  expect(shape(await (await survivor.post(refresh, {})).json()).result).toBe("Verified");
});

it("recovers over a canceled checkout without attaching a late charge to the new owner", { timeout: 20_000 }, async () => {
  const { app, premium } = phase2();
  const a = await client(app, "192.0.2.63");
  const b = await client(app, "192.0.2.64");
  const binding = await prepare(a);
  const abandoned = await prepare(b);
  const token = "fixture-existing-holder";
  provider.set(token, newPurchase(binding));
  await verify(a.post, token);
  const request = { operationId: randomId(), purchaseToken: token, authorization: { type: "code", code: await codeFor(a) } };
  expect((await command(b, "restore", request)).status).toBe(200);
  expect((await command(b, "restore", request)).status).toBe(200);
  expect(await prepare(b)).toBe(binding);
  const late = "fixture-abandoned-checkout";
  provider.set(late, newPurchase(abandoned));
  await premium.queueNotification("98781", late);
  await premium.scheduled();
  expect(provider.get(late)?.acknowledged).toBe(false);
  expect(await proxy.env.DB.prepare("SELECT resolution FROM notifications WHERE id = '98781'").first())
    .toMatchObject({ resolution: "purchase_binding" });
  expect(shape(await (await verify(b.post, late)).json()).code).toBe("purchase_binding");
});

it("keeps paid and historically ambiguous holders isolated", { timeout: 20_000 }, async () => {
  const { app } = phase2();
  const a = await client(app, "192.0.2.65");
  const b = await client(app, "192.0.2.66");
  const token = "fixture-existing-a";
  provider.set(token, newPurchase(await prepare(a)));
  provider.set("fixture-existing-b", newPurchase(await prepare(b)));
  await verify(a.post, token);
  await verify(b.post, "fixture-existing-b");
  expect(await proxy.env.DB.prepare("SELECT 1 FROM provisional_holders WHERE anchor = ?").bind(b.id).first()).toBeNull();
  const request = { operationId: randomId(), purchaseToken: token, authorization: { type: "code", code: await codeFor(a) } };
  expect((await command(b, "restore", request)).status).toBe(409);
  const legacy = await client(app, "192.0.2.67");
  await prepare(legacy);
  await proxy.env.DB.prepare("DELETE FROM provisional_holders WHERE anchor = ?").bind(legacy.id).run();
  await prepare(legacy);
  expect((await command(legacy, "restore", request)).status).toBe(409);
});

it("pauses only prepare and still handles in-flight sales, recovery and notifications", { timeout: 20_000 }, async () => {
  const { app, premium, phaseStore } = phase2(protection, "sales_paused");
  const a = await client(app, "192.0.2.68");
  expect(await (await command(a, "prepare")).json()).toMatchObject({ code: "sales_paused" });
  const recovery = new RecoveryStore(proxy.env.DB);
  expect(await recovery.holderForDevice(a.id)).toBeNull();
  const holder = await recovery.prepare(a.id, randomId(), randomId(), now);
  const token = "fixture-inflight";
  provider.set(token, newPurchase(holder.binding));
  ack.mockRejectedValueOnce(new Error("transient"));
  expect(shape(await (await verify(a.post, token)).json()).result).toBe("Verified");
  expect(provider.get(token)?.acknowledged).toBe(false);
  now += 60;
  await premium.scheduled();
  expect(provider.get(token)?.acknowledged).toBe(true);
  expect(shape(await (await a.post(refresh, {})).json()).result).toBe("Verified");
  const b = await client(app, "192.0.2.69");
  expect((await command(b, "restore", { operationId: randomId(), purchaseToken: token,
    authorization: { type: "code", code: await codeFor(a) } })).status).toBe(200);
  provider.set("fixture-paused-rtdn", newPurchase(holder.binding));
  await premium.queueNotification("98782", "fixture-paused-rtdn");
  await premium.scheduled();
  expect(provider.get("fixture-paused-rtdn")?.acknowledged).toBe(true);
  expect(await phaseStore.ack(await protection.hash("purchase", token))).toBeNull();
});

it("does not let a failing expired ack monopolize the next cron tick", { timeout: 20_000 }, async () => {
  const { app, premium, phaseStore } = phase2();
  const device = await client(app, "192.0.2.70");
  const binding = await prepare(device);
  const bad = "fixture-expired-ack";
  const good = "fixture-healthy-ack";
  for (const token of [bad, good]) {
    provider.set(token, newPurchase(binding));
    ack.mockRejectedValueOnce(new Error("offline"));
    await verify(device.post, token);
  }
  const id = await protection.hash("purchase", bad);
  await proxy.env.DB.prepare("UPDATE acknowledgments SET deadline = ?, next_at = ? WHERE purchase_id = ?")
    .bind(now - 60, now - 10, id).run();
  get.mockRejectedValueOnce(new Error("offline"));
  await premium.scheduled();
  expect((await phaseStore.ack(id))!.next_at).toBeGreaterThan(now + 60);
  now += 60;
  await premium.scheduled();
  expect(provider.get(good)?.acknowledged).toBe(true);
  expect(provider.get(bad)?.acknowledged).toBe(false);
});
