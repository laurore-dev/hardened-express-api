import request from "supertest";
import { loadConfig } from "../src/config.js";
import { openDatabase } from "../src/db/index.js";
import { seedDemoData } from "../src/db/seed.js";
import { createApp } from "../src/app.js";
import { createLogger } from "../src/logger.js";

export const PASSWORD = "test-password-123";
export const ORIGIN = "http://localhost:5173";

export async function makeApp(env: Record<string, string> = {}, fetchImpl?: typeof fetch) {
  const config = loadConfig({ NODE_ENV: "test", LOG_LEVEL: "silent", CORS_ORIGINS: ORIGIN, ...env });
  const db = openDatabase(":memory:");
  await seedDemoData(db, PASSWORD);
  const { app, ctx } = createApp({ db, config, logger: createLogger("silent"), fetch: fetchImpl });
  return { app, ctx, db, config };
}

/** A cookie-keeping client that already holds a CSRF token. */
export async function client(app: Parameters<typeof request.agent>[0]) {
  const agent = request.agent(app);
  const res = await agent.get("/api/auth/csrf").expect(200);
  const csrf: string = res.body.csrfToken;
  return { agent, csrf };
}

export async function loginAs(app: Parameters<typeof request.agent>[0], email: string) {
  const c = await client(app);
  await c.agent
    .post("/api/auth/login")
    .set("Origin", ORIGIN)
    .set("X-CSRF-Token", c.csrf)
    .send({ email, password: PASSWORD })
    .expect(200);
  return c;
}
