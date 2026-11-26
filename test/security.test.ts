import { describe, expect, it } from "vitest";
import request from "supertest";
import { client, makeApp, ORIGIN } from "./helpers.js";
import { loadConfig } from "../src/config.js";
import { cleanText } from "../src/security/sanitize.js";

describe("security headers", () => {
  it("sends a locked-down CSP and the usual hardening headers", async () => {
    const { app } = await makeApp();
    const res = await request(app).get("/health").expect(200);
    expect(res.headers["content-security-policy"]).toContain("default-src 'none'");
    expect(res.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["x-frame-options"]).toBe("DENY");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.headers["permissions-policy"]).toContain("camera=()");
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-request-id"]).toMatch(/^[\w-]+$/);
    // HSTS only in production
    expect(res.headers["strict-transport-security"]).toBeUndefined();
  });

  it("sends HSTS and __Host- cookies in production", async () => {
    const { app } = await makeApp({ NODE_ENV: "production", SEED_DEMO_DATA: "false" });
    const res = await request(app).get("/api/auth/csrf").expect(200);
    expect(res.headers["strict-transport-security"]).toContain("max-age=63072000");
    expect(String(res.headers["set-cookie"])).toMatch(/__Host-csrf=.*Secure/);
  });

  it("marks API responses as non-cacheable", async () => {
    const { app } = await makeApp();
    const res = await request(app).get("/api/auth/providers").expect(200);
    expect(res.headers["cache-control"]).toBe("no-store");
  });
});

describe("CORS and origin checks", () => {
  it("allows the configured front-end origin with credentials", async () => {
    const { app } = await makeApp();
    const res = await request(app).get("/api/auth/providers").set("Origin", ORIGIN);
    expect(res.headers["access-control-allow-origin"]).toBe(ORIGIN);
    expect(res.headers["access-control-allow-credentials"]).toBe("true");
  });

  it("does not reflect other origins", async () => {
    const { app } = await makeApp();
    const res = await request(app).get("/api/auth/providers").set("Origin", "https://evil.example");
    expect(res.headers["access-control-allow-origin"]).toBeUndefined();
  });

  it("rejects state-changing requests from foreign origins", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await client(app);
    const res = await agent
      .post("/api/auth/login")
      .set("Origin", "https://evil.example")
      .set("X-CSRF-Token", csrf)
      .send({ email: "admin@example.com", password: "x" });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe("origin_not_allowed");
  });
});

describe("CSRF", () => {
  it("rejects a POST without the token header", async () => {
    const { app } = await makeApp();
    const { agent } = await client(app);
    const res = await agent.post("/api/auth/login").send({ email: "a@example.com", password: "x" });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe("csrf_invalid");
  });

  it("rejects a forged token", async () => {
    const { app } = await makeApp();
    const { agent } = await client(app);
    const res = await agent.post("/api/auth/login").set("X-CSRF-Token", "forged").send({});
    expect(res.status).toBe(403);
  });
});

describe("input handling", () => {
  it("rejects bodies over 32kb", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await client(app);
    const res = await agent
      .post("/api/auth/login")
      .set("X-CSRF-Token", csrf)
      .set("Content-Type", "application/json")
      .send(JSON.stringify({ email: "a@example.com", password: "x".repeat(40_000) }));
    expect(res.status).toBe(413);
  });

  it("returns structured validation errors without internals", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await client(app);
    const res = await agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "nope", password: "" });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe("validation_failed");
    expect(res.body.error.fields.map((f: { path: string }) => f.path)).toEqual(["email", "password"]);
    expect(JSON.stringify(res.body)).not.toMatch(/at .*\.ts/);
  });

  it("returns JSON 404s", async () => {
    const { app } = await makeApp();
    const res = await request(app).get("/nope").expect(404);
    expect(res.body.error.code).toBe("not_found");
  });

  it("cleans control, invisible and markup characters from text", () => {
    expect(cleanText("  hi\u0000 <script>alert(1)</script>there‮  ")).toBe("hi alert(1)there");
    expect(cleanText("a\r\n\r\n\r\n\r\nb", { multiline: true })).toBe("a\n\nb");
    expect(cleanText("é")).toBe("é"); // NFC
  });
});

describe("config", () => {
  it("refuses demo data in production", () => {
    expect(() => loadConfig({ NODE_ENV: "production", CORS_ORIGINS: ORIGIN })).toThrow(/SEED_DEMO_DATA/);
  });
  it("refuses production without a CORS allowlist", () => {
    expect(() => loadConfig({ NODE_ENV: "production", SEED_DEMO_DATA: "false" })).toThrow(/CORS_ORIGINS/);
  });
});

describe("media", () => {
  it("serves images with ETag, caching and a sandbox CSP, and supports 304", async () => {
    const { app } = await makeApp();
    const res = await request(app).get("/media/burrito.svg").expect(200);
    expect(res.headers["content-type"]).toContain("image/svg+xml");
    expect(res.headers["cache-control"]).toContain("max-age=86400");
    expect(res.headers["content-security-policy"]).toContain("sandbox");
    await request(app).get("/media/burrito.svg").set("If-None-Match", res.headers.etag!).expect(304);
  });

  it("cannot be used for path traversal", async () => {
    const { app } = await makeApp();
    await request(app).get("/media/..%2Fpackage.json").expect(404);
    await request(app).get("/media/..%5C..%5Csrc%5Capp.ts").expect(404);
  });
});
