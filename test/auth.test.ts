import { describe, expect, it } from "vitest";
import { client, loginAs, makeApp, ORIGIN, PASSWORD } from "./helpers.js";
import { hashId } from "../src/auth/sessions.js";

describe("password login", () => {
  it("signs in, sets an HttpOnly SameSite session cookie and returns permissions", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await client(app);
    const res = await agent
      .post("/api/auth/login")
      .set("Origin", ORIGIN)
      .set("X-CSRF-Token", csrf)
      .send({ email: "Staff@Example.com", password: PASSWORD })
      .expect(200);
    expect(res.body.user).toMatchObject({ email: "staff@example.com", role: "staff" });
    expect(res.body.user.permissions).toContain("orders:update");
    const cookie = String(res.headers["set-cookie"]);
    expect(cookie).toMatch(/sid=[\w-]{40,}/);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Lax");

    const me = await agent.get("/api/auth/me").expect(200);
    expect(me.body.user.name).toBe("Sam Staff");
  });

  it("uses one generic error for wrong password and unknown user", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await client(app);
    const a = await agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "admin@example.com", password: "wrong" });
    const b = await agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "ghost@example.com", password: "wrong" });
    expect(a.status).toBe(401);
    expect(b.status).toBe(401);
    expect(a.body.error.message).toBe(b.body.error.message);
  });

  it("stores only a hash of the session id", async () => {
    const { app, db } = await makeApp();
    const { agent, csrf } = await client(app);
    const res = await agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "admin@example.com", password: PASSWORD });
    const sid = /sid=([^;]+)/.exec(String(res.headers["set-cookie"]))![1]!;
    expect(db.prepare("SELECT 1 FROM sessions WHERE id_hash = ?").get(sid)).toBeUndefined();
    expect(db.prepare("SELECT 1 FROM sessions WHERE id_hash = ?").get(hashId(sid))).toBeDefined();
  });

  it("issues a new session id on every login (no fixation)", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await client(app);
    const login = () =>
      agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "admin@example.com", password: PASSWORD });
    const first = /sid=([^;]+)/.exec(String((await login()).headers["set-cookie"]))![1];
    const second = /sid=([^;]+)/.exec(String((await login()).headers["set-cookie"]))![1];
    expect(first).not.toBe(second);
  });

  it("logout destroys the session server-side", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await loginAs(app, "admin@example.com");
    await agent.post("/api/auth/logout").set("X-CSRF-Token", csrf).expect(204);
    await agent.get("/api/auth/me").expect(401);
  });

  it("expires idle sessions", async () => {
    const { app, db } = await makeApp();
    const { agent } = await loginAs(app, "admin@example.com");
    db.prepare("UPDATE sessions SET last_seen_at = ?").run(Date.now() - 2 * 3_600_000);
    await agent.get("/api/auth/me").expect(401);
  });

  it("locks out brute force attempts with 429 and Retry-After", async () => {
    const { app } = await makeApp();
    const { agent, csrf } = await client(app);
    const attempt = () =>
      agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "admin@example.com", password: "guess" });
    for (let i = 0; i < 5; i++) expect((await attempt()).status).toBe(401);
    const blocked = await attempt();
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
    // even the right password is refused while blocked
    const right = await agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "admin@example.com", password: PASSWORD });
    expect(right.status).toBe(429);
  });

  it("refuses disabled accounts", async () => {
    const { app, db } = await makeApp();
    db.prepare("UPDATE users SET disabled = 1 WHERE email = 'jordan@example.com'").run();
    const { agent, csrf } = await client(app);
    const res = await agent.post("/api/auth/login").set("X-CSRF-Token", csrf).send({ email: "jordan@example.com", password: PASSWORD });
    expect(res.status).toBe(401);
  });

  it("records logins in the audit log", async () => {
    const { app, db } = await makeApp();
    await loginAs(app, "admin@example.com");
    const row = db.prepare("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1").get() as { action: string };
    expect(row.action).toBe("auth.login");
  });
});
