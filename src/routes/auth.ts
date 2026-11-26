import { Router } from "express";
import { z } from "zod";
import type { AppContext } from "../app.js";
import { audit } from "../db/index.js";
import { HttpError } from "../errors.js";
import { verifyPassword } from "../auth/passwords.js";
import { permissionsFor, type Role } from "../auth/permissions.js";
import {
  createSession,
  destroySession,
  sessionCookieName,
  sessionCookieOptions,
} from "../auth/sessions.js";
import { csrfCookieName } from "../security/csrf.js";
import { rateLimit } from "../security/rateLimit.js";
import { text } from "../security/sanitize.js";

const loginBody = z.strictObject({
  email: z.email().max(254).transform((e) => e.toLowerCase()),
  password: z.string().min(1).max(200),
});

export function authRoutes(ctx: AppContext) {
  const { db, config } = ctx;
  const r = Router();
  const cookieName = sessionCookieName(config);
  const ssoCookie = config.isProd ? "__Secure-sso" : "sso";
  const ssoCookieOpts = {
    httpOnly: true,
    secure: config.isProd,
    sameSite: "lax" as const, // must survive the top-level redirect back from the IdP
    path: "/api/auth/sso",
    maxAge: 10 * 60_000,
  };

  // 5 attempts per 15 minutes per IP+email, escalating up to a 30 minute block.
  const loginLimiter = rateLimit({
    name: "login",
    windowMs: 15 * 60_000,
    max: 5,
    maxBlockMs: 30 * 60_000,
    key: (req) => `${req.ip}|${String(req.body?.email ?? "").toLowerCase().slice(0, 254)}`,
  });
  ctx.limiters.push(loginLimiter);

  const me = (user: NonNullable<Express.Request["user"]>) => ({
    ...user,
    permissions: permissionsFor(user.role),
  });

  /** The SPA calls this first; the csrf middleware has already set the cookie. */
  r.get("/csrf", (req, res) => {
    res.json({ csrfToken: req.cookies[csrfCookieName(config)] });
  });

  r.get("/providers", (_req, res) => {
    res.json({ password: true, sso: Boolean(ctx.sso) });
  });

  r.post("/login", loginLimiter, async (req, res) => {
    const { email, password } = loginBody.parse(req.body);
    const user = db
      .prepare("SELECT id, email, name, role, password_hash, disabled FROM users WHERE email = ?")
      .get(email) as
      | { id: number; email: string; name: string; role: Role; password_hash: string | null; disabled: number }
      | undefined;

    const ok = await verifyPassword(password, user?.password_hash);
    if (!user || !ok || user.disabled) {
      audit(db, { action: "auth.login_failed", target: email, ip: req.ip });
      throw new HttpError(401, "invalid_credentials", "Email or password is incorrect.");
    }

    // A fresh id on every login prevents session fixation.
    if (req.sessionHash) destroySession(db, req.sessionHash);
    const sid = createSession(db, config, user.id, req);
    res.cookie(cookieName, sid, sessionCookieOptions(config));
    audit(db, { actorId: user.id, action: "auth.login", ip: req.ip });
    req.log.info({ userId: user.id }, "login");
    res.json({ user: me({ id: user.id, email: user.email, name: user.name, role: user.role }) });
  });

  r.post("/logout", (req, res) => {
    if (req.sessionHash) destroySession(db, req.sessionHash);
    res.clearCookie(cookieName, { path: "/" });
    if (req.user) audit(db, { actorId: req.user.id, action: "auth.logout", ip: req.ip });
    res.status(204).end();
  });

  r.get("/me", (req, res) => {
    if (!req.user) throw new HttpError(401, "unauthenticated", "Sign in required.");
    res.json({ user: me(req.user) });
  });

  // ---- Single sign-on (OpenID Connect) -----------------------------------

  r.get("/sso/start", async (_req, res) => {
    if (!ctx.sso) throw new HttpError(404, "sso_disabled", "Single sign-on is not configured.");
    const { url, state, nonce, verifier } = await ctx.sso.start();
    res.cookie(ssoCookie, JSON.stringify({ state, nonce, verifier }), ssoCookieOpts);
    res.redirect(302, url);
  });

  const callbackQuery = z.object({ code: z.string().min(1).max(2048), state: z.string().min(1).max(256) });

  r.get("/sso/callback", async (req, res) => {
    if (!ctx.sso) throw new HttpError(404, "sso_disabled", "Single sign-on is not configured.");
    const fail = (reason: string) => {
      req.log.warn({ reason }, "sso failed");
      res.clearCookie(ssoCookie, { path: ssoCookieOpts.path });
      res.redirect(302, `${config.APP_URL}/login?error=sso_failed`);
    };

    const q = callbackQuery.safeParse(req.query);
    let saved: { state: string; nonce: string; verifier: string } | null = null;
    try {
      saved = JSON.parse(req.cookies[ssoCookie] ?? "null");
    } catch {
      /* fall through */
    }
    if (!q.success || !saved || saved.state !== q.data.state) return fail("state_mismatch");

    let claims;
    try {
      claims = await ctx.sso.finish(q.data.code, saved.verifier, saved.nonce);
    } catch (err) {
      return fail((err as Error).message);
    }

    const subject = `${claims.iss}|${claims.sub}`;
    const email = typeof claims.email === "string" ? claims.email.toLowerCase() : null;
    const verified = claims.email_verified === true;
    const name = text(80).safeParse(claims.name ?? email ?? "SSO user");

    let user = db.prepare("SELECT id FROM users WHERE sso_subject = ?").get(subject) as { id: number } | undefined;
    if (!user && email && verified) {
      // Link an existing account only when the IdP vouches for the email address.
      const existing = db.prepare("SELECT id, sso_subject FROM users WHERE email = ?").get(email) as
        | { id: number; sso_subject: string | null }
        | undefined;
      if (existing && !existing.sso_subject) {
        db.prepare("UPDATE users SET sso_subject = ? WHERE id = ?").run(subject, existing.id);
        user = { id: existing.id };
      } else if (existing) {
        return fail("email_linked_elsewhere");
      }
    }
    if (!user) {
      if (!email) return fail("no_email_claim");
      const clash = db.prepare("SELECT 1 FROM users WHERE email = ?").get(email);
      if (clash) return fail("unverified_email_in_use");
      const { lastInsertRowid } = db
        .prepare("INSERT INTO users (email, name, role, sso_subject) VALUES (?, ?, 'customer', ?)")
        .run(email, name.success ? name.data : "SSO user", subject);
      user = { id: Number(lastInsertRowid) };
      audit(db, { actorId: user.id, action: "user.created_via_sso", ip: req.ip });
    }

    if (req.sessionHash) destroySession(db, req.sessionHash);
    const sid = createSession(db, config, user.id, req);
    res.clearCookie(ssoCookie, { path: ssoCookieOpts.path });
    res.cookie(cookieName, sid, sessionCookieOptions(config));
    audit(db, { actorId: user.id, action: "auth.login_sso", ip: req.ip });
    res.redirect(302, `${config.APP_URL}/`);
  });

  return r;
}
