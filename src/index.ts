import { z } from "zod";
import { ApiError } from "./application/ports";
import { RecoveryService } from "./application/recovery";
import { KeyMigration } from "./infrastructure/persistence/key-migration";
import { RecoveryStore } from "./infrastructure/persistence/recovery";
import { GoogleIntegrity } from "./infrastructure/security/integrity";
import { PremiumService } from "./application/premium";
import { GooglePlay } from "./infrastructure/billing/google";
import { D1Store } from "./infrastructure/persistence/d1";
import { nowSeconds, randomId, digest, SecretProtection } from "./infrastructure/security/crypto";
import { PubSubAuth } from "./infrastructure/security/pubsub";
import { EntitlementSigner } from "./infrastructure/security/signing";
import { buildApi, type Services } from "./presentation/api";

interface Env {
  DB: D1Database;
  APP_ENV: string;
  BILLING_MODE: string;
  ENTITLEMENT_ISSUER: string;
  ENTITLEMENT_KID: string;
  ENTITLEMENT_PRIVATE_JWK: string;
  PURCHASE_ENCRYPTION_KEY: string;
  IDENTIFIER_HMAC_KEY: string;
  IDENTIFIER_HMAC_PREVIOUS?: string;
  PURCHASE_ENCRYPTION_KID?: string;
  PURCHASE_ENCRYPTION_PREVIOUS?: string;
  CRYPTO_ROTATION_ID?: string;
  GOOGLE_PLAY_SERVICE_ACCOUNT_JSON?: string;
  PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON?: string;
  PLAY_INTEGRITY_CERTIFICATES?: string;
  PLAY_INTEGRITY_REQUIRE_DEVICE?: string;
  PLAY_INTEGRITY_MIN_VERSION?: string;
  PLAY_INTEGRITY_MAX_AGE_SECONDS?: string;
  GOOGLE_TIMEOUT_MS?: string;
  PREMIUM_DEVICE_LIMIT?: string;
  RECOVERY_CODE_KEY?: string;
  PUBSUB_PUSH_EMAIL?: string;
  PUBSUB_PUSH_AUDIENCE?: string;
  PUBSUB_SUBSCRIPTION?: string;
}

const key = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const config = z.object({
  APP_ENV: z.enum(["production", "sandbox"]),
  BILLING_MODE: z.enum(["disabled", "license_test", "commercial"]),
  ENTITLEMENT_ISSUER: z.url().refine(v => v.startsWith("https://")),
  ENTITLEMENT_KID: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
  ENTITLEMENT_PRIVATE_JWK: z.string().min(1),
  PURCHASE_ENCRYPTION_KEY: key,
  IDENTIFIER_HMAC_KEY: key,
  IDENTIFIER_HMAC_PREVIOUS: key.optional(),
  CRYPTO_ROTATION_ID: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/).optional(),
  PURCHASE_ENCRYPTION_KID: z.string().regex(/^[A-Za-z0-9_-]{1,32}$/).default("v1"),
  PURCHASE_ENCRYPTION_PREVIOUS: z.string().transform((value, context) => {
    try {
      return z.record(z.string().regex(/^[A-Za-z0-9_-]{1,32}$/), key).parse(JSON.parse(value));
    } catch {
      context.addIssue({ code: "custom", message: "Invalid AES keyring" });
      return z.NEVER;
    }
  }).optional(),
  GOOGLE_PLAY_SERVICE_ACCOUNT_JSON: z.string().min(1).optional(),
  PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON: z.string().min(1).optional(),
  PLAY_INTEGRITY_CERTIFICATES: z.string().regex(/^[A-Za-z0-9_-]{43}(,[A-Za-z0-9_-]{43})*$/).optional(),
  PLAY_INTEGRITY_REQUIRE_DEVICE: z.enum(["true", "false"]).default("false"),
  PLAY_INTEGRITY_MIN_VERSION: z.coerce.number().int().positive().default(1),
  PLAY_INTEGRITY_MAX_AGE_SECONDS: z.coerce.number().int().min(30).max(120).default(90),
  GOOGLE_TIMEOUT_MS: z.coerce.number().int().min(500).max(5000).default(2200),
  PREMIUM_DEVICE_LIMIT: z.coerce.number().int().min(1).max(10).default(3),
  RECOVERY_CODE_KEY: key.optional(),
  PUBSUB_PUSH_EMAIL: z.email().optional(),
  PUBSUB_PUSH_AUDIENCE: z.string().min(1).optional(),
  PUBSUB_SUBSCRIPTION: z.string().regex(/^projects\/[^/]+\/subscriptions\/[^/]+$/).optional(),
}).refine(e =>
  (e.BILLING_MODE === "disabled" || !!(e.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON && e.PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON && e.PLAY_INTEGRITY_CERTIFICATES && e.RECOVERY_CODE_KEY)) &&
  (e.BILLING_MODE !== "license_test" || e.APP_ENV === "sandbox") &&
  (e.BILLING_MODE !== "commercial" || (e.APP_ENV === "production" && !!e.PUBSUB_PUSH_EMAIL)) &&
  !!e.PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON === !!e.PLAY_INTEGRITY_CERTIFICATES &&
  (!e.RECOVERY_CODE_KEY || (e.RECOVERY_CODE_KEY !== e.PURCHASE_ENCRYPTION_KEY && e.RECOVERY_CODE_KEY !== e.IDENTIFIER_HMAC_KEY)) &&
  (e.PURCHASE_ENCRYPTION_KEY !== e.IDENTIFIER_HMAC_KEY) &&
  [e.PUBSUB_PUSH_EMAIL, e.PUBSUB_PUSH_AUDIENCE, e.PUBSUB_SUBSCRIPTION].filter(Boolean).length % 3 === 0,
);

const servicesByEnv = new WeakMap<Env, Services>();
function compose(env: Env): Services {
  const existing = servicesByEnv.get(env);
  if (existing) return existing;
  const { data: cfg, success } = config.safeParse(env);
  if (!success || !env.DB) throw new ApiError(503, "configuration_unavailable");
  const protection = new SecretProtection(cfg.PURCHASE_ENCRYPTION_KEY, cfg.IDENTIFIER_HMAC_KEY, {
    aesKid: cfg.PURCHASE_ENCRYPTION_KID, previousAes: cfg.PURCHASE_ENCRYPTION_PREVIOUS, previousHmac: cfg.IDENTIFIER_HMAC_PREVIOUS,
  });
  const store = new D1Store(env.DB, true);
  const recoveryStore = new RecoveryStore(env.DB);
  const signer = new EntitlementSigner({
    environment: cfg.APP_ENV, issuer: cfg.ENTITLEMENT_ISSUER, kid: cfg.ENTITLEMENT_KID, privateJwk: cfg.ENTITLEMENT_PRIVATE_JWK,
  });
  const premium = new PremiumService(store, new GooglePlay(cfg.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON ?? "", fetch, cfg.GOOGLE_TIMEOUT_MS), protection, signer,
    cfg.BILLING_MODE, nowSeconds, recoveryStore);
  const recoveryKey = cfg.RECOVERY_CODE_KEY && new SecretProtection(cfg.PURCHASE_ENCRYPTION_KEY, cfg.RECOVERY_CODE_KEY);
  const recovery = new RecoveryService(recoveryStore, premium, nowSeconds, {
    random: randomId, digest, recoveryCode: async value => {
      if (!recoveryKey) throw new ApiError(503, "configuration_unavailable");
      return recoveryKey.hash("recovery", value);
    },
  }, cfg.PREMIUM_DEVICE_LIMIT);
  const integrity = cfg.PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON && cfg.PLAY_INTEGRITY_CERTIFICATES
    ? new GoogleIntegrity(cfg.PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON, {
      certificates: cfg.PLAY_INTEGRITY_CERTIFICATES.split(","),
      minimumVersion: cfg.PLAY_INTEGRITY_MIN_VERSION,
      maxAgeSeconds: cfg.PLAY_INTEGRITY_MAX_AGE_SECONDS,
      requireDeviceIntegrity: cfg.PLAY_INTEGRITY_REQUIRE_DEVICE === "true",
    }, nowSeconds, fetch, cfg.GOOGLE_TIMEOUT_MS, cfg.APP_ENV === "sandbox") : undefined;
  const auth = cfg.PUBSUB_PUSH_EMAIL && cfg.PUBSUB_PUSH_AUDIENCE ? new PubSubAuth(cfg.PUBSUB_PUSH_EMAIL, cfg.PUBSUB_PUSH_AUDIENCE) : undefined;
  const migration = cfg.CRYPTO_ROTATION_ID ? new KeyMigration(env.DB, protection, cfg.CRYPTO_ROTATION_ID) : undefined;
  const services: Services = {
    store, premium, protection, recovery, integrity, migration, subscription: cfg.PUBSUB_SUBSCRIPTION, now: nowSeconds,
    verifyPush: authorization => {
      if (!auth) throw new ApiError(503, "push_disabled");
      return auth.verify(authorization);
    },
  };
  servicesByEnv.set(env, services);
  return services;
}

const app = buildApi(c => compose(c.env.bindings as Env));

export default {
  async fetch(request, env, context) {
    return app.fetch(request, { bindings: env }, context);
  },
  async scheduled(_controller, env) {
    try {
      const services = compose(env);
      await services.premium.scheduled();
      if (Math.floor(services.now() / 60) % 15 === 5) await services.migration?.step();
    } catch {
      console.error(JSON.stringify({ event: "scheduled_failed" }));
      throw new Error("scheduled_failed");
    }
  },
} satisfies ExportedHandler<Env>;
