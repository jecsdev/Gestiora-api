import { z } from "zod";
import { ApiError } from "../../application/ports";
import { PACKAGE } from "../../domain/premium";
import { GoogleFetchError, GoogleOAuth, GoogleOAuthResponseError, boundedFetch } from "../google-http";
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

type Denial = "request_package" | "request_hash" | "timestamp" | "recognition" | "app_package"
  | "certificate" | "version" | "license" | "device" | "decode_rejected";

class IntegrityDenied extends ApiError {
  constructor(readonly reason: Denial) {
    super(403, "integrity_denied");
  }
}

type CertificateCounts = { receivedCount: number; configuredCount: number; matchedCount: number };

export function evaluateIntegrity(input: unknown, expected: string, now: number, policy: IntegrityPolicy,
  reportCertificates?: (counts: CertificateCounts) => void) {
  const parsed = verdict.safeParse(input);
  if (!parsed.success) throw new ApiError(503, "integrity_unavailable");
  const { requestDetails: request, appIntegrity: app, accountDetails: account, deviceIntegrity: device } =
    parsed.data.tokenPayloadExternal;
  const certificates = new Set(policy.certificates.map(normalizeDigest));
  if (request.requestPackageName !== PACKAGE) throw new IntegrityDenied("request_package");
  if (request.requestHash !== expected) throw new IntegrityDenied("request_hash");
  if (!Number.isSafeInteger(request.timestampMillis) ||
      request.timestampMillis > now * 1000 + 30_000 ||
      request.timestampMillis < (now - policy.maxAgeSeconds) * 1000) throw new IntegrityDenied("timestamp");
  if (app.appRecognitionVerdict !== "PLAY_RECOGNIZED") throw new IntegrityDenied("recognition");
  if (app.packageName !== PACKAGE) throw new IntegrityDenied("app_package");
  if (reportCertificates) {
    const received = new Set((app.certificateSha256Digest ?? []).map(normalizeDigest));
    reportCertificates({
      receivedCount: received.size,
      configuredCount: certificates.size,
      matchedCount: [...received].filter(cert => certificates.has(cert)).length,
    });
  }
  if (!app.certificateSha256Digest?.length ||
      !app.certificateSha256Digest.every(cert => certificates.has(normalizeDigest(cert)))) {
    throw new IntegrityDenied("certificate");
  }
  if (!Number.isSafeInteger(app.versionCode) || app.versionCode! < policy.minimumVersion) throw new IntegrityDenied("version");
  if (account.appLicensingVerdict !== "LICENSED") throw new IntegrityDenied("license");
  if (policy.requireDeviceIntegrity && !device?.deviceRecognitionVerdict?.includes("MEETS_DEVICE_INTEGRITY")) {
    throw new IntegrityDenied("device");
  }
}

export class GoogleIntegrity {
  private readonly oauth: GoogleOAuth;

  constructor(secret: string, private readonly policy: IntegrityPolicy,
    private readonly now: () => number, private readonly fetcher: typeof fetch = fetch,
    private readonly timeout = 2200, private readonly diagnostics = false) {
    this.oauth = new GoogleOAuth(secret, "https://www.googleapis.com/auth/playintegrity", fetcher, timeout);
  }

  async verify(token: string | undefined, expected: string, requestId?: string) {
    const progress = (stage: "oauth" | "decode" | "verdict", outcome: "start" | "ok", upstreamStatus?: number) => {
      if (this.diagnostics) console.info(JSON.stringify({ event: "play_integrity_progress", requestId, stage, outcome, upstreamStatus }));
    };
    if (!token || token.length > 12000 || !/^[A-Za-z0-9._~=-]+$/.test(token)) {
      if (this.diagnostics) console.warn(JSON.stringify({
        event: "play_integrity_denied", requestId, stage: "token", reason: token ? "malformed" : "missing",
      }));
      throw new ApiError(403, "integrity_required");
    }
    let stage: "oauth" | "decode" | "parse" = "oauth";
    let failure: "oauth_local" | "decode_local" | "http" | "response_body" | "schema" = "oauth_local";
    let upstreamStatus: number | undefined;
    try {
      progress("oauth", "start");
      const bearer = await this.oauth.authorize();
      progress("oauth", "ok");
      stage = "decode";
      failure = "decode_local";
      const response = await boundedFetch(this.fetcher,
        `https://playintegrity.googleapis.com/v1/${PACKAGE}:decodeIntegrityToken`,
        {
          method: "POST",
          headers: { authorization: "Bearer " + bearer, "content-type": "application/json" },
          body: JSON.stringify({ integrity_token: token }),
        }, false, this.timeout);
      upstreamStatus = response.status;
      if (!response.ok) {
        failure = "http";
        if (response.status === 401) this.oauth.invalidate();
        await response.body?.cancel();
        if (response.status === 400) throw new IntegrityDenied("decode_rejected");
        throw new Error("decode_failed");
      }
      progress("decode", "ok", upstreamStatus);
      stage = "parse";
      failure = "response_body";
      const input: unknown = await response.json();
      failure = "schema";
      evaluateIntegrity(input, expected, this.now(), this.policy, this.diagnostics
        ? counts => console.info(JSON.stringify({ event: "play_integrity_certificates", requestId, ...counts }))
        : undefined);
      progress("verdict", "ok");
    } catch (error) {
      if (this.diagnostics) {
        const provider = error instanceof GoogleFetchError || error instanceof GoogleOAuthResponseError;
        const denied = error instanceof IntegrityDenied;
        const reason = provider || denied ? error.reason : failure;
        console.warn(JSON.stringify({
          event: denied ? "play_integrity_denied" : "play_integrity_unavailable",
          requestId, stage: denied && stage === "parse" ? "verdict" : stage, reason,
          upstreamStatus: provider ? error.status : upstreamStatus,
        }));
      }
      if (error instanceof ApiError) throw error;
      throw new ApiError(503, "integrity_unavailable");
    }
  }
}
