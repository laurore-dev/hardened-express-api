import { createHash, randomBytes } from "node:crypto";
import type { CookieOptions, Request } from "express";
import type { DB } from "../db/index.js";
import type { Config } from "../config.js";
import type { Role } from "./permissions.js";

export interface SessionUser {
  id: number;
  email: string;
  name: string;
  role: Role;
}

/**
 * Opaque server-side sessions. The browser only ever holds a random 256-bit
 * id in an HttpOnly cookie; the database stores its SHA-256, so a leaked
 * database dump cannot be replayed as live sessions.
 */
export const hashId = (id: string) => createHash("sha256").update(id).digest("hex");

/** `__Host-` cookies must be Secure, Path=/ and have no Domain: they can't be set by subdomains. */
export function sessionCookieName(config: Config) {
  return config.isProd ? "__Host-sid" : "sid";
}

export function sessionCookieOptions(config: Config): CookieOptions {
  return {
    httpOnly: true,
    secure: config.isProd,
    sameSite: "lax",
    path: "/",
    maxAge: config.SESSION_ABSOLUTE_HOURS * 3_600_000,
  };
}

export function createSession(db: DB, config: Config, userId: number, req: Request): string {
  const id = randomBytes(32).toString("base64url");
  const now = Date.now();
  db.prepare(
    "INSERT INTO sessions (id_hash, user_id, created_at, last_seen_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)",
  ).run(
    hashId(id),
    userId,
    now,
    now,
    now + config.SESSION_ABSOLUTE_HOURS * 3_600_000,
    req.ip ?? null,
    String(req.headers["user-agent"] ?? "").slice(0, 200),
  );
  db.prepare("UPDATE users SET last_login_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?").run(userId);
  return id;
}

/** Looks up a session, enforcing both the idle and the absolute timeout. */
export function resolveSession(
  db: DB,
  config: Config,
  rawId: string | undefined,
): { user: SessionUser; idHash: string } | null {
  if (!rawId || rawId.length > 100) return null;
  const idHash = hashId(rawId);
  const row = db
    .prepare(
      `SELECT s.last_seen_at, s.expires_at, u.id, u.email, u.name, u.role, u.disabled
         FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.id_hash = ?`,
    )
    .get(idHash) as
    | { last_seen_at: number; expires_at: number; id: number; email: string; name: string; role: Role; disabled: number }
    | undefined;

  if (!row) return null;
  const now = Date.now();
  const idleExpired = now - row.last_seen_at > config.SESSION_IDLE_MINUTES * 60_000;
  if (row.disabled || idleExpired || now > row.expires_at) {
    db.prepare("DELETE FROM sessions WHERE id_hash = ?").run(idHash);
    return null;
  }
  // Only touch the row once a minute to avoid a write on every request.
  if (now - row.last_seen_at > 60_000) {
    db.prepare("UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?").run(now, idHash);
  }
  return { user: { id: row.id, email: row.email, name: row.name, role: row.role }, idHash };
}

export function destroySession(db: DB, idHash: string) {
  db.prepare("DELETE FROM sessions WHERE id_hash = ?").run(idHash);
}

export function destroyUserSessions(db: DB, userId: number) {
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(userId);
}

export function pruneExpiredSessions(db: DB, config: Config) {
  const now = Date.now();
  db.prepare("DELETE FROM sessions WHERE expires_at < ? OR last_seen_at < ?").run(
    now,
    now - config.SESSION_IDLE_MINUTES * 60_000,
  );
}
