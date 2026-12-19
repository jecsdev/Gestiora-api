type MaintenanceEnv = { DB: D1Database; APP_ENV: string; BILLING_MODE: string };

export default {
  async fetch(request, env) {
    const headers = { "Cache-Control": "no-store" };
    if (request.method === "GET" && new URL(request.url).pathname === "/health" &&
        env.APP_ENV === "production" && env.BILLING_MODE === "disabled") {
      try {
        if (await env.DB.prepare("SELECT 1 AS ok").first<number>("ok") === 1) {
          return Response.json({ status: "maintenance" }, { headers });
        }
      } catch {
        // Never return database errors to callers.
      }
    }
    return Response.json({ status: "unavailable" }, { status: 503, headers });
  },
} satisfies ExportedHandler<MaintenanceEnv>;
