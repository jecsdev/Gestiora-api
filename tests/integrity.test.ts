import { describe, expect, it, vi } from "vitest";
import { generateKeyPairSync } from "node:crypto";
import { evaluateIntegrity, GoogleIntegrity, integrityHash } from "../src/infrastructure/security/integrity";
import { b64, digest, SecretProtection, utf8 } from "../src/infrastructure/security/crypto";
import { PACKAGE } from "../src/domain/premium";

const now = 1_790_000_000;
const certificate = b64(new Uint8Array(32).fill(7));
const policy = { certificates: [certificate], minimumVersion: 2, requireDeviceIntegrity: true, maxAgeSeconds: 90 };
const expected = "fixture-request-hash";
const response = () => ({
  tokenPayloadExternal: {
    requestDetails: { requestPackageName: PACKAGE, requestHash: expected, timestampMillis: String(now * 1000) },
    appIntegrity: { packageName: PACKAGE, certificateSha256Digest: [certificate], versionCode: "2", appRecognitionVerdict: "PLAY_RECOGNIZED" },
    accountDetails: { appLicensingVerdict: "LICENSED" },
    deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_DEVICE_INTEGRITY"] },
  },
});

describe("Standard Integrity", () => {
  it("accepts a Play Recognized, licensed, fresh request and keeps relaxed device policy optional", () => {
    const input = response();
    expect(() => evaluateIntegrity(input, expected, now, policy)).not.toThrow();
    input.tokenPayloadExternal.deviceIntegrity.deviceRecognitionVerdict = [];
    expect(() => evaluateIntegrity(input, expected, now, policy)).toThrow("integrity_denied");
    expect(() => evaluateIntegrity(input, expected, now, { ...policy, requireDeviceIntegrity: false })).not.toThrow();
  });

  it.each([
    ["unrecognized", (p: ReturnType<typeof response>["tokenPayloadExternal"]) => { p.appIntegrity.appRecognitionVerdict = "UNRECOGNIZED_VERSION"; }],
    ["package", (p: ReturnType<typeof response>["tokenPayloadExternal"]) => { p.requestDetails.requestPackageName = "other"; }],
    ["certificate", (p: ReturnType<typeof response>["tokenPayloadExternal"]) => { p.appIntegrity.certificateSha256Digest = ["other"]; }],
    ["request hash", (p: ReturnType<typeof response>["tokenPayloadExternal"]) => { p.requestDetails.requestHash = "other"; }],
    ["timestamp", (p: ReturnType<typeof response>["tokenPayloadExternal"]) => { p.requestDetails.timestampMillis = String((now - 91) * 1000); }],
    ["license", (p: ReturnType<typeof response>["tokenPayloadExternal"]) => { p.accountDetails.appLicensingVerdict = "UNEVALUATED"; }],
    ["version", (p: ReturnType<typeof response>["tokenPayloadExternal"]) => { p.appIntegrity.versionCode = "1"; }],
  ])("rejects invalid %s", (_name, alter) => {
    const input = response();
    alter(input.tokenPayloadExternal);
    expect(() => evaluateIntegrity(input, expected, now, policy)).toThrow("integrity_denied");
  });

  it("matches the Kotlin byte fixture", async () => {
    expect(await integrityHash("/v1/premium/devices", "A".repeat(43), "B".repeat(32), await digest('{"v":1,"action":"prepare"}')))
      .toBe("Ua2ULVj6Z6DG-K2_8yI8HPvuV1UCaYDEA_vNzB68BB4");
  });

  it.each([
    { stage: "oauth", oauthStatus: 401, decodeStatus: 200, diagnostic: true, upstreamStatus: 401 },
    { stage: "decode", oauthStatus: 200, decodeStatus: 403, diagnostic: true, upstreamStatus: 403 },
    { stage: "parse", oauthStatus: 200, decodeStatus: 200, diagnostic: true, upstreamStatus: 200 },
    { stage: "parse", oauthStatus: 200, decodeStatus: 200, diagnostic: false, upstreamStatus: 200 },
  ])("reports only safe metadata for $stage when enabled ($diagnostic)", async ({
    stage, oauthStatus, decodeStatus, diagnostic, upstreamStatus,
  }) => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const secret = JSON.stringify({
      client_email: "fixture@example.com", private_key: privateKey.export({ format: "pem", type: "pkcs8" }),
    });
    const fetcher = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ access_token: "fixture", expires_in: 3600 }, { status: oauthStatus }))
      .mockResolvedValueOnce(Response.json({ invalid: "sensitive fixture" }, { status: decodeStatus }));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const adapter = new GoogleIntegrity(secret, policy, () => now, fetcher, 2200, diagnostic);
      await expect(adapter.verify("fixture-token", expected)).rejects.toMatchObject({
        status: 503, code: "integrity_unavailable",
      });
      expect(warn.mock.calls).toEqual(diagnostic
        ? [[JSON.stringify({ event: "play_integrity_unavailable", stage, upstreamStatus })]]
        : []);
    } finally {
      warn.mockRestore();
    }
  });


  it("uses scoped OAuth, handles quota as unavailable and avoids replaying a decode", async () => {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const secret = JSON.stringify({ client_email: "fixture@example.com", private_key: privateKey.export({ format: "pem", type: "pkcs8" }) });
    const fetcher = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ access_token: "fixture", expires_in: 3600 }))
      .mockResolvedValueOnce(Response.json(response()))
      .mockResolvedValueOnce(new Response(null, { status: 429 }));
    const adapter = new GoogleIntegrity(secret, policy, () => now, fetcher);
    await adapter.verify("fixture-token", expected);
    await expect(adapter.verify("fixture-token-two", expected)).rejects.toMatchObject({ status: 503, code: "integrity_unavailable" });
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(fetcher.mock.calls[1][0]).toBe("https://playintegrity.googleapis.com/v1/com.jecsdev.gestiora:decodeIntegrityToken");
    expect(fetcher.mock.calls[1][1]?.body).toBe('{"integrity_token":"fixture-token"}');
  });
});

it("decrypts previous AES versions and preserves current and previous HMAC candidates", async () => {
  const secret = (n: number) => b64(new Uint8Array(32).fill(n));
  const initial = new SecretProtection(secret(1), secret(2));
  const rotated = new SecretProtection(secret(3), secret(4), { aesKid: "v2", previousAes: { v1: secret(1) }, previousHmac: secret(2) });
  const old = await initial.encrypt("purchase-token", "context");
  expect(await rotated.decrypt(old, "context")).toBe("purchase-token");
  const key = await crypto.subtle.importKey("raw", new Uint8Array(32).fill(1), "AES-GCM", false, ["encrypt"]);
  const iv = new Uint8Array(12).fill(4);
  const legacy = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8("context") }, key, utf8("purchase-token"));
  expect(await rotated.decrypt(b64(iv) + "." + b64(new Uint8Array(legacy)), "context")).toBe("purchase-token");
  await expect(rotated.decrypt(old, "other-context")).rejects.toThrow();
  expect(await rotated.hashes("purchase", "purchase-token")).toEqual([
    await rotated.hash("purchase", "purchase-token"), await initial.hash("purchase", "purchase-token"),
  ]);
});
