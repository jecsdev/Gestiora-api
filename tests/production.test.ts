import worker from "../src/index";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { productionConfig } from "../scripts/prepare-production";

const sandbox = { name: "gestiora-api-sandbox", uuid: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" };
const production = { name: "gestiora-api-production", uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" };

it("reuses staging policy with an isolated, disabled production Worker", () => {
  const source = JSON.parse(readFileSync("wrangler.jsonc", "utf8"));
  const config = productionConfig([production, sandbox]);
  expect(source.env.sandbox.name).toBe(sandbox.name);
  expect(source.env.sandbox.d1_databases[0].database_name).toBe(sandbox.name);
  expect(source.env.sandbox.vars.BILLING_MODE).toBe("disabled");
  const publicVars = {
    ENTITLEMENT_ISSUER: "https://api.gestiora.jecsdev.com",
    ENTITLEMENT_KID: "gestiora-prod-v1",
    PUBSUB_PUSH_EMAIL: "gestiora-rtdn-push@gestiora-production.iam.gserviceaccount.com",
    PUBSUB_PUSH_AUDIENCE: "https://api.gestiora.jecsdev.com/v1/billing/google/notifications",
    PUBSUB_SUBSCRIPTION: "projects/gestiora-production/subscriptions/gestiora-rtdn-push",
  };
  for (const name of Object.keys(publicVars)) expect(source.env.sandbox.vars).not.toHaveProperty(name);
  expect(config.vars).toEqual({ ...source.env.sandbox.vars, ...publicVars, APP_ENV: "production", BILLING_MODE: "disabled" });
  expect(config.name).toBe(production.name);
  expect(config.d1_databases).toEqual([{
    binding: "DB", database_name: production.name, database_id: production.uuid, migrations_dir: "../migrations",
  }]);
  expect(source.routes).toBeUndefined();
  expect(source.env.sandbox.routes).toBeUndefined();
  expect(config.routes).toEqual([{
    pattern: "api.gestiora.jecsdev.com", custom_domain: true, zone_name: "jecsdev.com",
  }]);
  expect(config.triggers.crons).toEqual(["* * * * *"]);
  expect(config.secrets.required.toSorted()).toEqual([
    "ENTITLEMENT_PRIVATE_JWK", "PURCHASE_ENCRYPTION_KEY",
    "IDENTIFIER_HMAC_KEY", "RECOVERY_CODE_KEY", "GOOGLE_PLAY_SERVICE_ACCOUNT_JSON",
    "PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON", "PLAY_INTEGRITY_CERTIFICATES",
  ].sort());
  expect(JSON.stringify(config)).not.toContain("sandbox");
});

it.each([
  [sandbox], [production], [sandbox, production, production],
  [sandbox, { ...production, uuid: sandbox.uuid.toUpperCase() }],
  [sandbox, { ...production, uuid: "00000000-0000-0000-0000-000000000000" }],
  [sandbox, { ...production, uuid: "invalid" }],
])("refuses missing, ambiguous or shared D1 bindings %#", (...rows) => {
  expect(() => productionConfig(rows)).toThrow();
});

it.each([
  { PUBSUB_PUSH_AUDIENCE: "https://fixture.invalid/push" },
  { ENTITLEMENT_KID: "sandbox" },
  { ENTITLEMENT_PRIVATE_JWK: "fixture" },
  { BILLING_MODE: "commercial" },
])("rejects unsafe production variables %#", overrides => {
  const source = JSON.parse(readFileSync("wrangler.jsonc", "utf8"));
  Object.assign(source.env.production.vars, overrides);
  expect(() => productionConfig([sandbox, production], source)).toThrow("Unsafe production configuration");
});

it.each(["ENTITLEMENT_KID", "RECOVERY_CODE_KEY"])("rejects a missing secret replaced by %s", replacement => {
  const source = JSON.parse(readFileSync("wrangler.jsonc", "utf8"));
  source.env.production.secrets.required[0] = replacement;
  expect(() => productionConfig([sandbox, production], source)).toThrow("Unsafe production configuration");
});

it("blocks checkout in the actual production entrypoint before touching D1 or Google", async () => {
  const config = productionConfig([sandbox, production]);
  const env = {
    ...config.vars, DB: {} as D1Database,
    ENTITLEMENT_PRIVATE_JWK: "fixture", PURCHASE_ENCRYPTION_KEY: "a".repeat(43),
    IDENTIFIER_HMAC_KEY: "b".repeat(43), RECOVERY_CODE_KEY: "c".repeat(43),
    PLAY_INTEGRITY_CERTIFICATES: "d".repeat(43), PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON: "fixture",
    GOOGLE_PLAY_SERVICE_ACCOUNT_JSON: "fixture",
  };
  for (const [mode, code] of [[config.vars.BILLING_MODE, "billing_disabled"], ["license_test", "configuration_unavailable"]]) {
    const request = new Request("https://fixture.invalid/v1/premium/devices", { method: "POST" });
    const response = await worker.fetch(request as Parameters<typeof worker.fetch>[0], { ...env, BILLING_MODE: mode }, {} as ExecutionContext);
    expect(response.status).toBe(503);
    expect(await response.json()).toMatchObject({ code });
  }
});
