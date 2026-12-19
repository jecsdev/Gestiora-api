import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { z } from "zod";

const inventory = z.array(z.object({ name: z.string(), uuid: z.string() }));

const productionVars = z.strictObject({
  APP_ENV: z.literal("production"),
  BILLING_MODE: z.literal("disabled"),
  PREMIUM_DEVICE_LIMIT: z.string(),
  PLAY_INTEGRITY_REQUIRE_DEVICE: z.string(),
  PLAY_INTEGRITY_MIN_VERSION: z.string(),
  PLAY_INTEGRITY_MAX_AGE_SECONDS: z.string(),
  GOOGLE_TIMEOUT_MS: z.string(),
  ENTITLEMENT_ISSUER: z.literal("https://api.gestiora.jecsdev.com"),
  ENTITLEMENT_KID: z.literal("gestiora-prod-v1"),
  PUBSUB_PUSH_EMAIL: z.literal("gestiora-rtdn-push@gestiora-production.iam.gserviceaccount.com"),
  PUBSUB_PUSH_AUDIENCE: z.literal("https://api.gestiora.jecsdev.com/v1/billing/google/notifications"),
  PUBSUB_SUBSCRIPTION: z.literal("projects/gestiora-production/subscriptions/gestiora-rtdn-push"),
});
const secretNames = [
  "ENTITLEMENT_PRIVATE_JWK", "PURCHASE_ENCRYPTION_KEY", "IDENTIFIER_HMAC_KEY", "RECOVERY_CODE_KEY",
  "GOOGLE_PLAY_SERVICE_ACCOUNT_JSON", "PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON", "PLAY_INTEGRITY_CERTIFICATES",
];
const productionSecrets = z.strictObject({
  required: z.array(z.string()).length(secretNames.length).refine(names => secretNames.every(name => names.includes(name))),
});

export function productionConfig(databases: unknown, source = JSON.parse(readFileSync("wrangler.jsonc", "utf8"))) {
  const rows = inventory.parse(databases);
  function databaseId(name: string) {
    const matches = rows.filter(row => row.name === name);
    const id = matches[0]?.uuid.toLowerCase();
    if (matches.length !== 1 || !z.uuid().safeParse(id).success || id === "00000000-0000-0000-0000-000000000000") {
      throw new Error("Missing or invalid D1 database: " + name);
    }
    return id;
  }
  const prod = source.env.production;
  const routes = z.tuple([z.strictObject({
    pattern: z.literal("api.gestiora.jecsdev.com"),
    custom_domain: z.literal(true),
    zone_name: z.literal("jecsdev.com"),
  })]).parse(prod.routes);
  const stagingId = databaseId("gestiora-api-sandbox");
  const productionId = databaseId("gestiora-api-production");
  if (productionId === stagingId || prod.name !== "gestiora-api-production" ||
      prod.d1_databases.length !== 1 || prod.d1_databases[0].binding !== "DB" ||
      prod.d1_databases[0].database_name !== prod.name || prod.workers_dev !== false || prod.preview_urls !== false ||
      !productionVars.safeParse(prod.vars).success || !productionSecrets.safeParse(prod.secrets).success) {
    throw new Error("Unsafe production configuration");
  }
  return {
    name: prod.name, main: "../" + source.main, compatibility_date: source.compatibility_date,
    assets: { ...source.assets, directory: "../" + source.assets.directory },
    observability: source.observability, upload_source_maps: source.upload_source_maps,
    triggers: source.triggers, routes, workers_dev: false, preview_urls: false,
    vars: prod.vars, secrets: prod.secrets,
    d1_databases: [{
      binding: "DB", database_name: prod.name, database_id: productionId, migrations_dir: "../migrations",
    }],
  };
}

if (import.meta.main) {
  const result = execFileSync(process.execPath, ["node_modules/wrangler/bin/wrangler.js", "d1", "list", "--json"], { encoding: "utf8" });
  const config = productionConfig(JSON.parse(result));
  mkdirSync(".wrangler", { recursive: true });
  writeFileSync(".wrangler/production.json", JSON.stringify(config, null, 2) + "\n");
  console.log("Prepared .wrangler/production.json (disabled). No deployment or secret changes.");
}
