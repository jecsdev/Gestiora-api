import { expect, it, vi } from "vitest";
import maintenance from "../src/maintenance";

const first = vi.fn();
const prepare = vi.fn(() => ({ first }));
const env = { APP_ENV: "production", BILLING_MODE: "disabled", DB: { prepare } as unknown as D1Database };
const call = (path: string, method = "GET", bindings = env) =>
  maintenance.fetch(new Request("https://example.org" + path, { method }), bindings);

it("only reports maintenance when the production D1 probe succeeds", async () => {
  first.mockResolvedValueOnce(1);
  const response = await call("/health");
  expect(response.status).toBe(200);
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(await response.json()).toEqual({ status: "maintenance" });
  expect(prepare).toHaveBeenCalledWith("SELECT 1 AS ok");
  first.mockRejectedValueOnce(new Error("private"));
  const failure = await call("/health");
  expect(failure.status).toBe(503);
  expect(await failure.text()).not.toContain("private");
});

it("rejects other requests and unexpected configuration without querying D1", async () => {
  prepare.mockClear();
  expect((await call("/health", "POST")).status).toBe(503);
  expect((await call("/v1/installations/register", "POST")).status).toBe(503);
  expect((await call("/health", "GET", { ...env, BILLING_MODE: "commercial" })).status).toBe(503);
  expect(prepare).not.toHaveBeenCalled();
});
