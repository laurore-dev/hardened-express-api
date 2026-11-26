import { Router, type RequestHandler } from "express";
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { AppContext } from "../app.js";
import { requirePermission } from "../auth/permissions.js";

export function menuRoutes({ db }: AppContext) {
  const r = Router();
  r.get("/", requirePermission("menu:read"), (_req, res) => {
    const items = db
      .prepare(
        "SELECT id, name, category, price_cents AS priceCents, '/media/' || image AS imageUrl FROM menu_items WHERE active = 1 ORDER BY category, name",
      )
      .all();
    res.json({ items });
  });
  return r;
}

export function analyticsRoutes({ db }: AppContext) {
  const r = Router();
  r.get("/summary", requirePermission("analytics:read"), (_req, res) => {
    const one = <T>(sql: string, ...args: (string | number)[]) => db.prepare(sql).get(...args) as T;
    const since7 = new Date(Date.now() - 7 * 86_400_000).toISOString();
    const today = new Date().toISOString().slice(0, 10);

    const revenue7d = one<{ v: number }>(
      "SELECT COALESCE(SUM(total_cents),0) AS v FROM orders WHERE status != 'cancelled' AND created_at >= ?",
      since7,
    ).v;
    const ordersToday = one<{ v: number }>("SELECT COUNT(*) AS v FROM orders WHERE substr(created_at,1,10) = ?", today).v;
    const activeOrders = one<{ v: number }>(
      "SELECT COUNT(*) AS v FROM orders WHERE status IN ('received','preparing','ready')",
    ).v;
    const openTickets = one<{ v: number }>("SELECT COUNT(*) AS v FROM tickets WHERE status = 'open'").v;
    const customers = one<{ v: number }>("SELECT COUNT(*) AS v FROM users WHERE role = 'customer'").v;
    const avgOrder = one<{ v: number | null }>(
      "SELECT AVG(total_cents) AS v FROM orders WHERE status != 'cancelled' AND created_at >= ?",
      since7,
    ).v;

    const byDay = db
      .prepare(
        `SELECT substr(created_at,1,10) AS day, COUNT(*) AS orders, SUM(total_cents) AS revenueCents
           FROM orders WHERE status != 'cancelled' AND created_at >= ?
          GROUP BY day ORDER BY day`,
      )
      .all(since7);
    const byStatus = db.prepare("SELECT status, COUNT(*) AS count FROM orders GROUP BY status").all();
    const byLocation = db
      .prepare("SELECT location, COUNT(*) AS count FROM orders WHERE created_at >= ? GROUP BY location ORDER BY count DESC")
      .all(since7);

    res.json({
      cards: {
        revenue7dCents: revenue7d,
        ordersToday,
        activeOrders,
        openTickets,
        customers,
        avgOrderCents: Math.round(avgOrder ?? 0),
      },
      byDay,
      byStatus,
      byLocation,
    });
  });
  return r;
}

const auditQuery = z.object({ limit: z.coerce.number().int().min(1).max(200).default(50) });

export function auditRoutes({ db }: AppContext) {
  const r = Router();
  r.get("/", requirePermission("audit:read"), (req, res) => {
    const { limit } = auditQuery.parse(req.query);
    const entries = db
      .prepare(
        `SELECT a.id, a.action, a.target, a.meta, a.created_at AS createdAt, u.name AS actor
           FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.id DESC LIMIT ?`,
      )
      .all(limit)
      .map((e) => ({ ...e, meta: e.meta ? JSON.parse(String(e.meta)) : null }));
    res.json({ entries });
  });
  return r;
}

/**
 * Serves the menu images with a strong ETag and a long immutable cache, the
 * way a CDN subdomain would. Only files that exist at startup can be served,
 * so there is no path traversal surface at all.
 */
export function mediaHandler(dir: string): RequestHandler {
  const files = new Map<string, { body: Buffer; etag: string }>();
  for (const name of readdirSync(dir)) {
    if (!/^[a-z0-9-]+\.svg$/.test(name)) continue;
    const body = readFileSync(join(dir, name));
    files.set(name, { body, etag: `"${createHash("sha256").update(body).digest("base64url").slice(0, 27)}"` });
  }
  return (req, res) => {
    const file = files.get(String(req.params.file));
    if (!file) {
      res.status(404).json({ error: { code: "not_found", message: "No such media.", requestId: req.id } });
      return;
    }
    res.setHeader("ETag", file.etag);
    res.setHeader("Cache-Control", "public, max-age=86400, stale-while-revalidate=604800");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    // SVG can carry script; this CSP makes the browser refuse to run any of it.
    res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox");
    if (req.headers["if-none-match"] === file.etag) {
      res.status(304).end();
      return;
    }
    res.type("image/svg+xml").send(file.body);
  };
}
