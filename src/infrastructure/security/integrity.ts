import { z } from "zod";
import { ApiError } from "../../application/ports";
import { PACKAGE } from "../../domain/premium";
import { GoogleOAuth, GoogleOAuthResponseError, boundedFetch } from "../google-http";
import { digest } from "./crypto";

export interface IntegrityPolicy {
  certificates: readonly string[];
  minimumVersion: number;
  requireDeviceIntegrity: boolean;
  maxAgeSeconds: number;
}

export const integrityHash = (path: string, installation: string, nonce: string, bodyHash: string) =>
  digest(["GESTIORA-INTEGRITY-V1", PACKAGE, "POST", path, installation, nonce, bodyHash].join("\n"));

const verdict = z.object({
  tokenPayloadExternal: z.object({
    requestDetails: z.object({
      requestPackageName: z.string(), requestHash: z.string(),
      timestampMillis: z.union([z.string().regex(/^\d{1,16}$/), z.number().int()]).transform(Number),
    }),
    appIntegrity: z.object({
      appRecognitionVerdict: z.string(),
      packageName: z.string().optional(),
      certificateSha256Digest: z.array(z.string()).optional(),
      versionCode: z.union([z.string().regex(/^\d{1,16}$/), z.number().int()]).transform(Number).optional(),
    }),
    accountDetails: z.object({ appLicensingVerdict: z.string() }),
    deviceIntegrity: z.object({ deviceRecognitionVerdict: z.array(z.string()).optional() }).optional(),
  }),
});

function normalizeDigest(value: string) {
  return value.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}

export function evaluateIntegrity(input: unknown, expected: string, now: number, policy: IntegrityPolicy) {
  const parsed = verdict.safeParse(input);
  if (!parsed.success) throw new ApiError(503, "integrity_unavailable");
  const { requestDetails: request, appIntegrity: app, accountDetails: account, deviceIntegrity: device } =
    parsed.data.tokenPayloadExternal;
  const certificates = new Set(policy.certificates.map(normalizeDigest));
  if (request.requestPackageName !== PACKAGE || request.requestHash !== expected ||
      !Number.isSafeInteger(request.timestampMillis) ||
      request.timestampMillis > now * 1000 + 30_000 ||
      request.timestampMillis < (now - policy.maxAgeSeconds) * 1000 ||
      app.appRecognitionVerdict !== "PLAY_RECOGNIZED" || app.packageName !== PACKAGE ||
      !app.certificateSha256Digest?.length ||
      !app.certificateSha256Digest.every(cert => certificates.has(normalizeDigest(cert))) ||
      !Number.isSafeInteger(app.versionCode) || app.versionCode! < policy.minimumVersion ||
      account.appLicensingVerdict !== "LICENSED" ||
      (policy.requireDeviceIntegrity && !device?.deviceRecognitionVerdict?.includes("MEETS_DEVICE_INTEGRITY"))) {
    throw new ApiError(403, "integrity_denied");
  }
}

export class GoogleIntegrity {
  private readonly oauth: GoogleOAuth;

  constructor(secret: string, private readonly policy: IntegrityPolicy,
    private readonly now: () => number, private readonly fetcher: typeof fetch = fetch,
    private readonly timeout = 2200, private readonly logUnavailable = false) {
    this.oauth = new GoogleOAuth(secret, "https://www.googleapis.com/auth/playintegrity", fetcher, timeout);
  }

  async verify(token: string | undefined, expected: string) {
    if (!token || token.length > 12000 || !/^[A-Za-z0-9._~=-]+$/.test(token)) {
      throw new ApiError(403, "integrity_required");
    }
    let stage: "oauth" | "decode" | "parse" = "oauth";
    let upstreamStatus: number | undefined;
    try {
      const bearer = await this.oauth.authorize();
      stage = "decode";
      const response = await boundedFetch(this.fetcher,
        `https://playintegrity.googleapis.com/v1/${PACKAGE}:decodeIntegrityToken`,
        {
          method: "POST",
          headers: { authorization: "Bearer " + bearer, "content-type": "application/json" },
          body: JSON.stringify({ integrity_token: token }),
        }, false, this.timeout);
      upstreamStatus = response.status;
      if (!response.ok) {
        if (response.status === 401) this.oauth.invalidate();
        await response.body?.cancel();
        if (response.status === 400) throw new ApiError(403, "integrity_denied");
        throw new Error("decode_failed");
      }
      stage = "parse";
      const input: unknown = await response.json();
      evaluateIntegrity(input, expected, this.now(), this.policy);
    } catch (error) {
      if (this.logUnavailable && (!(error instanceof ApiError) || error.code === "integrity_unavailable")) {
        console.warn(JSON.stringify({
          event: "play_integrity_unavailable", stage,
          upstreamStatus: error instanceof GoogleOAuthResponseError ? error.status : upstreamStatus,
        }));
      }
      if (error instanceof ApiError) throw error;
      throw new ApiError(503, "integrity_unavailable");
    }
  }
}
