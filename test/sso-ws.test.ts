import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import request from "supertest";
import WebSocket from "ws";
import { loginAs, makeApp, ORIGIN } from "./helpers.js";
import { startMockIdp } from "../dev/mock-idp.js";
import { attachChat } from "../src/ws/chat.js";

const CLIENT = { clientId: "test-client", clientSecret: "test-secret-not-real", redirectUri: "http://localhost:4000/api/auth/sso/callback" };

describe("OIDC single sign-on (against a local mock IdP)", () => {
  let idp: Awaited<ReturnType<typeof startMockIdp>>;
  beforeAll(async () => {
    idp = await startMockIdp(CLIENT);
  });
  afterAll(() => idp.close());

  const ssoEnv = () => ({
    OIDC_ISSUER: idp.issuer,
    OIDC_CLIENT_ID: CLIENT.clientId,
    OIDC_CLIENT_SECRET: CLIENT.clientSecret,
    OIDC_REDIRECT_URI: CLIENT.redirectUri,
  });

  it("is reported as disabled when not configured", async () => {
    const { app } = await makeApp();
    const res = await request(app).get("/api/auth/providers").expect(200);
    expect(res.body.sso).toBe(false);
    await request(app).get("/api/auth/sso/start").expect(404);
  });

  it("completes code + PKCE flow, verifies the ID token and creates a session", async () => {
    const { app, db } = await makeApp(ssoEnv());
    const agent = request.agent(app);

    const start = await agent.get("/api/auth/sso/start").expect(302);
    const authorize = new URL(start.headers.location!);
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authorize.searchParams.get("state")).toBeTruthy();
    expect(authorize.searchParams.get("nonce")).toBeTruthy();

    // Follow the IdP redirect manually (it's a different server).
    const idpRes = await fetch(authorize, { redirect: "manual" });
    const callback = new URL(idpRes.headers.get("location")!);
    const done = await agent.get(`${callback.pathname}${callback.search}`).expect(302);
    expect(done.headers.location).toBe("http://localhost:5173/");

    const me = await agent.get("/api/auth/me").expect(200);
    expect(me.body.user).toMatchObject({ email: "sso.user@example.com", role: "customer" });
    const row = db.prepare("SELECT sso_subject FROM users WHERE email = 'sso.user@example.com'").get() as { sso_subject: string };
    expect(row.sso_subject).toBe(`${idp.issuer}|mock-user-1`);
  });

  it("rejects a callback whose state does not match the cookie", async () => {
    const { app } = await makeApp(ssoEnv());
    const agent = request.agent(app);
    await agent.get("/api/auth/sso/start").expect(302);
    const res = await agent.get("/api/auth/sso/callback?code=abc&state=attacker").expect(302);
    expect(res.headers.location).toContain("error=sso_failed");
    await agent.get("/api/auth/me").expect(401);
  });
});

describe("WebSocket support chat", () => {
  let server: Server;
  let url: string;
  let app: Awaited<ReturnType<typeof makeApp>>;
  let chat: { close(): void };

  beforeAll(async () => {
    app = await makeApp();
    server = createServer(app.app);
    chat = attachChat(server, app.ctx);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `ws://127.0.0.1:${(server.address() as AddressInfo).port}/ws/chat`;
  });
  afterAll(() => {
    chat.close();
    server.close();
  });

  const cookieOf = async (email: string) => {
    const { agent } = await loginAs(app.app, email);
    const jar = (agent as unknown as { jar: { getCookie(n: string, o: object): { value: string } } }).jar;
    return `sid=${jar.getCookie("sid", { path: "/", domain: "127.0.0.1", secure: false, script: false }).value}`;
  };

  const open = (headers: Record<string, string>) =>
    new Promise<{ ws: WebSocket; next: () => Promise<any> }>((resolve, reject) => {
      const ws = new WebSocket(url, { headers });
      const queue: any[] = [];
      const waiters: ((m: any) => void)[] = [];
      ws.on("message", (d) => {
        const m = JSON.parse(d.toString());
        const w = waiters.shift();
        w ? w(m) : queue.push(m);
      });
      ws.on("open", () =>
        resolve({ ws, next: () => (queue.length ? Promise.resolve(queue.shift()) : new Promise((r) => waiters.push(r))) }),
      );
      ws.on("unexpected-response", (_req, res) => reject(new Error(String(res.statusCode))));
      ws.on("error", reject);
    });

  it("rejects connections without a session", async () => {
    await expect(open({ Origin: ORIGIN })).rejects.toThrow("401");
  });

  it("rejects connections from other origins (cross-site WebSocket hijacking)", async () => {
    const cookie = await cookieOf("staff@example.com");
    await expect(open({ Origin: "https://evil.example", Cookie: cookie })).rejects.toThrow("403");
  });

  it("delivers sanitised messages to everyone in the ticket room and persists them", async () => {
    const staff = await open({ Origin: ORIGIN, Cookie: await cookieOf("staff@example.com") });
    const customer = await open({ Origin: ORIGIN, Cookie: await cookieOf("customer@example.com") });
    expect((await staff.next()).type).toBe("hello");
    expect((await customer.next()).type).toBe("hello");

    staff.ws.send(JSON.stringify({ type: "join", ticketId: 1 }));
    expect(await staff.next()).toEqual({ type: "joined", ticketId: 1 });

    customer.ws.send(JSON.stringify({ type: "message", ticketId: 1, body: "Thanks!<img src=x onerror=alert(1)>" }));
    const got = await staff.next();
    expect(got.type).toBe("message");
    expect(got.message.body).toBe("Thanks!");
    expect(got.message.author).toBe("Casey Customer");

    const stored = app.db.prepare("SELECT body FROM messages ORDER BY id DESC LIMIT 1").get() as { body: string };
    expect(stored.body).toBe("Thanks!");
    staff.ws.close();
    customer.ws.close();
  });

  it("stops a customer from joining someone else's ticket", async () => {
    const customer = await open({ Origin: ORIGIN, Cookie: await cookieOf("customer@example.com") });
    await customer.next();
    customer.ws.send(JSON.stringify({ type: "join", ticketId: 2 })); // ticket 2 belongs to Jordan
    expect(await customer.next()).toMatchObject({ type: "error", code: "forbidden" });
    customer.ws.send("not json");
    expect(await customer.next()).toMatchObject({ type: "error", code: "invalid_message" });
    customer.ws.close();
  });
});
