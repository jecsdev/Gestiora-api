import { describe, expect, it, vi } from "vitest";
import { decide, PRODUCT, type Subscription } from "../src/domain/premium";
import { boundedFetch, GooglePlay, parseSubscription } from "../src/infrastructure/billing/google";
import { b64, decode, jws, nowSeconds, unb64, utf8 } from "../src/infrastructure/security/crypto";
import { EntitlementSigner } from "../src/infrastructure/security/signing";
import { PubSubAuth } from "../src/infrastructure/security/pubsub";

const now = 500_000;
const fixture: Subscription = {
  state: "ACTIVE", start: now - 20, acknowledged: false, test: false,
  items: [{ product: PRODUCT, plan: "monthly", kind: "renewing", expiry: now + 1200 }],
};

describe("Play subscription decisions", () => {
  it.each(["ACTIVE", "IN_GRACE_PERIOD", "CANCELED"])("accepts %s with paid or grace time", state => {
    expect(decide({ ...fixture, state }, now, false)).toEqual({
      kind: "Verified", expiry: now + 1200, plan: "monthly", test: false, needsAck: true,
    });
  });
  it.each(["PENDING", "PENDING_PURCHASE_CANCELED", "EXPIRED", "PAUSED", "ON_HOLD"])("rejects %s", state => {
    expect(decide({ ...fixture, state }, now, false)).toEqual({ kind: "Rejected", code: "subscription_inactive" });
  });
  it("uses only effective line items, including during deferred changes", () => {
    expect(decide({ ...fixture, items: [
      { product: PRODUCT, plan: "prepaid-8m", kind: "prepaid", expiry: null },
      ...fixture.items,
    ] }, now, false)).toMatchObject({ kind: "Verified", plan: "monthly" });
  });
  it.each([1, 2, 3, 4, 6, 8])("allows %s month prepaid", months => {
    expect(decide({ ...fixture, items: [
      { product: PRODUCT, kind: "prepaid", plan: "prepaid-" + months + "m", expiry: now + 100 },
    ] }, now, false)).toMatchObject({ kind: "Verified" });
  });
  it.each([{ product: "arbitrary" }, { plan: "prepaid-5m" }, { plan: "prepaid-8m" }, { kind: "unsupported" }, { expiry: now }])(
    "rejects an invalid item %j", changes => {
      expect(decide({ ...fixture, items: [{ ...fixture.items[0], ...changes }] }, now, false).kind).toBe("Rejected");
    },
  );
  it("isolates Play tests", () => {
    expect(decide({ ...fixture, test: true }, now, false)).toMatchObject({ kind: "Rejected", code: "test_purchase" });
    expect(decide({ ...fixture, test: true }, now, true)).toMatchObject({ kind: "Verified", test: true });
  });
  it("parses authoritative fields and fails closed on invalid timestamps or unknown states", () => {
    const response = {
      subscriptionState: "SUBSCRIPTION_STATE_CANCELED",
      acknowledgementState: "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED",
      startTime: "2026-03-01T00:00:00Z", linkedPurchaseToken: "old",
      testPurchase: {}, externalAccountIdentifiers: { obfuscatedExternalAccountId: "play-binding" },
      lineItems: [{ productId: PRODUCT, expiryTime: "2026-04-01T00:00:00.123456Z", offerDetails: { basePlanId: "monthly" }, autoRenewingPlan: {} }],
    };
    expect(parseSubscription(response)).toMatchObject({ state: "CANCELED", acknowledged: true, test: true, owner: "play-binding", linkedToken: "old" });
    expect(() => parseSubscription({ ...response, subscriptionState: "SUBSCRIPTION_STATE_NEW" })).toThrow();
    expect(() => parseSubscription({ ...response, startTime: "invalid" })).toThrow();
    expect(() => parseSubscription({ ...response, lineItems: [] })).toThrow();
  });
  it("retries a provider failure with a bounded AbortSignal", async () => {
    const fetcher = vi.fn<typeof fetch>()
      .mockImplementationOnce(async (_url, options) => {
        expect(options?.signal).toBeInstanceOf(AbortSignal);
        throw new DOMException("Timed out", "TimeoutError");
      }).mockResolvedValueOnce(new Response(null, { status: 200 }));
    expect((await boundedFetch(fetcher, "https://fixture.invalid", {}, true)).status).toBe(200);
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it("blocks provider redirects in the Workers-compatible manual mode", async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, {
      status: 307, headers: { location: "https://redirect.invalid" },
    }));
    await expect(boundedFetch(fetcher, "https://fixture.invalid")).rejects.toThrow("provider_timeout");
    expect(fetcher).toHaveBeenCalledExactlyOnceWith("https://fixture.invalid",
      expect.objectContaining({ redirect: "manual" }));
  });
  it("caches scoped OAuth and distinguishes unknown tokens from provider failures", async () => {
    const rsa = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
    const pem = "-----BEGIN PRIVATE KEY-----\n" +
      btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("pkcs8", rsa.privateKey) as ArrayBuffer))) +
      "\n-----END PRIVATE KEY-----\n";
    const fetcher = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ access_token: "fixture", expires_in: 3600 }))
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(new Response(null, { status: 403 }));
    const play = new GooglePlay(JSON.stringify({ client_email: "fixture@example.invalid", private_key: pem }), fetcher);
    await expect(play.get("missing/token")).resolves.toBeNull();
    await expect(play.get("unavailable")).rejects.toThrow("provider_unavailable");
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(fetcher.mock.calls[1][0]).toContain("/com.jecsdev.gestiora/purchases/subscriptionsv2/tokens/missing%2Ftoken");
    expect(fetcher.mock.calls[1][1]?.headers).toMatchObject({ authorization: "Bearer fixture" });
  });
});

it("signs bounded ES256 entitlements with RFC 7515 raw signatures", async () => {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const signer = new EntitlementSigner({ environment: "production", issuer: "https://fixture.invalid", kid: "new", privateJwk: JSON.stringify(await crypto.subtle.exportKey("jwk", kp.privateKey)) });
  const grant = { installation: "device", thumbprint: "device", source: "VerifiedPurchase" as const, expiry: now + 500_000, test: false, scopes: ["pdf_export"] };
  const { token, expiry } = await signer.issue(grant, now);
  const [header, payload, signature] = token.split(".");
  expect(expiry).toBe(now + 72 * 3600);
  expect(JSON.parse(decode(unb64(header)))).toEqual({ alg: "ES256", typ: "JWT", kid: "new" });
  expect(JSON.parse(decode(unb64(payload)))).toMatchObject({ sub: "device", exp: expiry, iat: now, cnf: { jkt: "device" }, test: false });
  expect(unb64(signature)).toHaveLength(64);
  expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, kp.publicKey, unb64(signature), utf8(header + "." + payload))).toBe(true);
  expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, kp.publicKey, unb64(signature), utf8(header + "." + b64(utf8("{}"))))).toBe(false);
  await expect(signer.issue({ ...grant, test: true }, now)).rejects.toThrow("test_entitlement");
  expect((await signer.issue({ ...grant, expiry: now + 20 }, now)).expiry).toBe(now + 20);
});

it("validates Pub/Sub signature, issuer, audience, service account and temporal claims", async () => {
  const kp = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const keys = [{ ...await crypto.subtle.exportKey("jwk", kp.publicKey), kid: "key", use: "sig", alg: "RS256" }];
  const fetcher = vi.fn<typeof fetch>().mockImplementation(async () => Response.json({ keys }));
  const auth = new PubSubAuth("push@example.invalid", "gestiora-rtdn", fetcher);
  const claims = { iss: "https://accounts.google.com", aud: "gestiora-rtdn", email: "push@example.invalid",
    email_verified: true, sub: "123", iat: nowSeconds() - 60, exp: nowSeconds() + 900 };
  const sign = async (overrides = {}) => "Bearer " + await jws(kp.privateKey, "RS256", "key", { ...claims, ...overrides });
  const token = await sign();
  await expect(auth.verify(token)).resolves.toBeUndefined();
  await expect(auth.verify(await sign({ aud: "other" }))).rejects.toThrow("push_unauthorized");
  await expect(auth.verify(await sign({ email_verified: false }))).rejects.toThrow("push_unauthorized");
  await expect(auth.verify(await sign({ exp: nowSeconds() - 1 }))).rejects.toThrow("push_unauthorized");
  const parts = token.split(".");
  parts[2] = b64(new Uint8Array(256));
  await expect(auth.verify(parts.join("."))).rejects.toThrow("push_unauthorized");
  expect(fetcher).toHaveBeenCalledTimes(1);
});
