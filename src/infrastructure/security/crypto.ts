const encoder = new TextEncoder();
export const utf8 = (s: string) => encoder.encode(s);
export const decode = (b: BufferSource) => new TextDecoder().decode(b);
export function b64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("invalid_base64url");
  const result = Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  if (b64(result) !== value) throw new Error("invalid_base64url");
  return result;
}

export const randomId = () => b64(crypto.getRandomValues(new Uint8Array(24)));
export const digest = async (value: string) => b64(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(value))));
export const nowSeconds = () => Math.floor(Date.now() / 1000);

export function importP256(x: string, y: string) {
  return crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x, y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
}

export async function jws(key: CryptoKey, algorithm: "ES256" | "RS256", kid: string | undefined, claims: object) {
  const input = [b64(utf8(JSON.stringify({ alg: algorithm, typ: "JWT", kid }))), b64(utf8(JSON.stringify(claims)))].join(".");
  const params = algorithm === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : "RSASSA-PKCS1-v1_5";
  return input + "." + b64(new Uint8Array(await crypto.subtle.sign(params, key, utf8(input))));
}

export class SecretProtection {
  private readonly encryption = new Map<string, Promise<CryptoKey>>();
  private readonly mac = new Map<string, Promise<CryptoKey>>();

  constructor(private readonly encryptionSecret: string, private readonly macSecret: string,
    private readonly options: {
      aesKid?: string;
      previousAes?: Record<string, string>;
      previousHmac?: string;
    } = {}) {}

  async hash(purpose: string, value: string) {
    return this.hashWith(this.macSecret, purpose, value);
  }

  async hashes(purpose: string, value: string) {
    const current = await this.hash(purpose, value);
    const previous = this.options.previousHmac;
    return previous && previous !== this.macSecret
      ? [current, await this.hashWith(previous, purpose, value)] : [current];
  }

  private async hashWith(secret: string, purpose: string, value: string) {
    let key = this.mac.get(secret);
    if (!key) {
      key = crypto.subtle.importKey("raw", this.secret(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      this.mac.set(secret, key);
    }
    return b64(new Uint8Array(await crypto.subtle.sign("HMAC", await key, utf8(purpose + ":" + value))));
  }

  async encrypt(value: string, context: string) {
    const kid = this.options.aesKid ?? "v1";
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(kid + ":" + context) },
      await this.key(this.encryptionSecret), utf8(value));
    return [kid, b64(iv), b64(new Uint8Array(data))].join(".");
  }

  async decrypt(value: string, context: string) {
    const parts = value.split(".");
    const active = this.options.aesKid ?? "v1";
    const legacy = parts.length === 2;
    if (!legacy && parts.length !== 3) throw new Error("invalid_ciphertext");
    const [kid, iv, data] = legacy ? ["v1", ...parts] : parts;
    const key = kid === active ? this.encryptionSecret : this.options.previousAes?.[kid];
    if (!key) throw new Error("unknown_encryption_key");
    return decode(await crypto.subtle.decrypt({
      name: "AES-GCM", iv: unb64(iv), additionalData: utf8(legacy ? context : kid + ":" + context),
    }, await this.key(key), unb64(data)));
  }

  needsEncryptionMigration(value: string) {
    return value.split(".").length !== 3 || !value.startsWith((this.options.aesKid ?? "v1") + ".");
  }

  private key(secret: string) {
    let key = this.encryption.get(secret);
    if (!key) {
      key = crypto.subtle.importKey("raw", this.secret(secret), "AES-GCM", false, ["encrypt", "decrypt"]);
      this.encryption.set(secret, key);
    }
    return key;
  }

  private secret(encoded: string) {
    const bytes = unb64(encoded);
    if (bytes.length !== 32) throw new Error("invalid_secret");
    return bytes;
  }
}