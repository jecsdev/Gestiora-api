import { z } from "zod";
import { jws, nowSeconds, unb64 } from "./security/crypto";

const service = z.object({ client_email: z.email(), private_key: z.string() });
const oauth = z.object({ access_token: z.string().min(1), expires_in: z.number().int().positive() });
const oauthUrl = "https://oauth2.googleapis.com/token";

export async function boundedFetch(fetcher: typeof fetch, url: string, init: RequestInit = {}, retry = false, timeout = 2200) {
  for (let attempt = 0; ; attempt++) {
    try {
      const res = await fetcher(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(timeout) });
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        await res.body?.cancel();
        throw new Error("provider_redirect");
      }
      if (!retry || attempt || res.headers.has("retry-after") || (res.status !== 429 && res.status < 500)) return res;
      await res.body?.cancel();
    } catch {
      if (!retry || attempt) throw new Error("provider_timeout");
    }
    await new Promise(resolve => setTimeout(resolve, 125 + Math.random() * 125));
  }
}

export class GoogleOAuthResponseError extends Error {
  constructor(readonly status: number) {
    super("provider_credentials");
  }
}

export class GoogleOAuth {
  private token?: { value: string; expiry: number };
  private pending?: Promise<string>;
  private key?: Promise<CryptoKey>;

  constructor(private readonly secret: string, private readonly scope: string, private readonly fetcher: typeof fetch = fetch, private readonly timeout = 2200) {}

  async authorize() {
    if (this.token && this.token.expiry > nowSeconds() + 60) return this.token.value;
    this.pending ??= this.requestToken().finally(() => { this.pending = undefined; });
    return this.pending;
  }

  private async requestToken() {
    const credentials = service.parse(JSON.parse(this.secret));
    const pkcs8 = credentials.private_key.match(/^-----BEGIN PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----\s*$/)?.[1];
    if (!pkcs8) throw new Error("provider_credentials");
    this.key ??= crypto.subtle.importKey("pkcs8",
      unb64(pkcs8.replace(/\s|=/g, "").replace(/\+/g, "-").replace(/\//g, "_")),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
    const now = nowSeconds();
    const assertion = await jws(await this.key, "RS256", undefined, {
      iss: credentials.client_email, scope: this.scope,
      aud: oauthUrl, iat: now, exp: now + 3600,
    });
    const res = await boundedFetch(this.fetcher, oauthUrl, {
      method: "POST",
      body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }),
    }, true, this.timeout);
    if (!res.ok) {
      await res.body?.cancel();
      throw new GoogleOAuthResponseError(res.status);
    }
    const body = oauth.parse(await res.json());
    this.token = { value: body.access_token, expiry: now + body.expires_in };
    return this.token.value;
  }

  invalidate() { this.token = undefined; }
}
