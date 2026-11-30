import { z } from "zod";
import { ApiError } from "../../application/ports";
import { boundedFetch } from "../google-http";
import { decode, nowSeconds, unb64, utf8 } from "./crypto";

const header = z.object({ alg: z.literal("RS256"), kid: z.string().min(1).max(128) });
const claims = z.object({
  iss: z.enum(["https://accounts.google.com", "accounts.google.com"]),
  aud: z.string(), email: z.email(), email_verified: z.literal(true),
  sub: z.string().min(1), iat: z.number().int(), exp: z.number().int(),
});
const jwks = z.object({ keys: z.array(z.object({
  kid: z.string(), kty: z.literal("RSA"), alg: z.literal("RS256"), use: z.literal("sig"), n: z.string(), e: z.string(),
})).max(32) });

export class PubSubAuth {
  private cache?: { keys: Map<string, CryptoKey>; expires: number };
  private pending?: Promise<void>;
  private lastLoad = 0;

  constructor(private readonly email: string, private readonly audience: string, private readonly fetcher: typeof fetch = fetch) {}

  async verify(authorization?: string) {
    const denied = new ApiError(401, "push_unauthorized");
    let parts: string[], parsedHeader: z.infer<typeof header>, parsedClaims: z.infer<typeof claims>, signature: Uint8Array<ArrayBuffer>;
    const now = nowSeconds();
    try {
      if (!authorization?.startsWith("Bearer ") || authorization.length > 8192) throw denied;
      parts = authorization.slice(7).split(".");
      if (parts.length !== 3) throw denied;
      parsedHeader = header.parse(JSON.parse(decode(unb64(parts[0]))));
      parsedClaims = claims.parse(JSON.parse(decode(unb64(parts[1]))));
      signature = unb64(parts[2]);
      if (parsedClaims.aud !== this.audience || parsedClaims.email !== this.email ||
        parsedClaims.exp <= now || parsedClaims.iat > now + 30 || parsedClaims.exp <= parsedClaims.iat) throw denied;
    } catch {
      throw denied;
    }
    if (!this.cache || this.cache.expires <= now || (!this.cache.keys.has(parsedHeader.kid) && now - this.lastLoad >= 60)) {
      this.pending ??= this.load(now).finally(() => { this.pending = undefined; });
      await this.pending;
    }
    const key = this.cache?.keys.get(parsedHeader.kid);
    if (!key || !await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, signature, utf8(parts[0] + "." + parts[1]))) throw denied;
  }

  private async load(now: number) {
    this.lastLoad = now;
    const res = await boundedFetch(this.fetcher, "https://www.googleapis.com/oauth2/v3/certs", {}, true);
    if (!res.ok) throw new ApiError(503, "push_keys_unavailable");
    const data = jwks.parse(await res.json());
    const keys = new Map(await Promise.all(data.keys.map(async ({ kid, n, e }) => [
      kid, await crypto.subtle.importKey("jwk", { kty: "RSA", n, e },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]),
    ] as const)));
    const maxAge = Number(res.headers.get("cache-control")?.match(/max-age=(\d+)/)?.[1] ?? 300);
    this.cache = { keys, expires: now + Math.min(86400, maxAge) };
  }
}
