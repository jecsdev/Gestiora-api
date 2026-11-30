import { OFFLINE_SECONDS, PACKAGE, PRODUCT } from "../../domain/premium";
import { jws, randomId } from "./crypto";

export interface SigningConfig {
  environment: "production" | "sandbox";
  issuer: string;
  kid: string;
  privateJwk: string;
}

export interface Grant {
  installation: string;
  thumbprint: string;
  source: "VerifiedPurchase" | "AuthorizedReview";
  expiry: number;
  test: boolean;
  scopes: string[];
}

export class EntitlementSigner {
  private key?: Promise<CryptoKey>;
  constructor(private readonly config: SigningConfig) {}

  async issue(grant: Grant, now: number) {
    if (grant.test && this.config.environment !== "sandbox") throw new Error("test_entitlement");
    const expiry = Math.min(grant.expiry, now + OFFLINE_SECONDS);
    if (!Number.isSafeInteger(expiry) || expiry <= now) throw new Error("expired_grant");
    const id = randomId();
    const claims = {
      v: 1, iss: this.config.issuer, aud: PACKAGE, sub: grant.installation,
      env: this.config.environment, product: PRODUCT, source: grant.source,
      jti: id, iat: now, exp: expiry, cnf: { jkt: grant.thumbprint },
      test: grant.test, scopes: grant.scopes,
    };
    this.key ??= crypto.subtle.importKey("jwk", JSON.parse(this.config.privateJwk),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    return { id, expiry, token: await jws(await this.key, "ES256", this.config.kid, claims) };
  }
}
