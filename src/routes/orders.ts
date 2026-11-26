import { Router } from "express";
import { z } from "zod";
import type { AppContext } from "../app.js";
import { audit, transaction } from "../db/index.js";
import { HttpError } from "../errors.js";
import { hasPermission, requirePermission } from "../auth/permissions.js";
import { id, text } from "../security/sanitize.js";

export const ORDER_STATUSES = ["received", "preparing", "ready", "completed", "cancelled"] as const;
type Status = (typeof ORDER_STATUSES)[number];

/** Allowed status changes. Anything not listed here is rejected with 409. */
const TRANSITIONS: Record<Status, readonly Status[]> = {
  received: ["preparing", "cancelled"],
  preparing: ["ready", "cancelled"],
  ready: ["completed", "cancelled"],
  completed: [],
  cancelled: [],
};

const LOCATIONS = ["Downtown", "Northside", "Airport"] as const;

const listQuery = z.object({
  status: z.enum(ORDER_STATUSES).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(25),
  before: id.optional(), // keyset pagination: pass the last id you saw
});

const createBody = z.strictObject({
  location: z.enum(LOCATIONS),
  notes: text(500, { min: 0, multiline: true }).default(""),
  items: z
    .array(z.strictObject({ menuItemId: id, qty: z.number().int().min(1).max(20) }))
    .min(1)
    .max(30),
});

const statusBody = z.strictObject({ status: z.enum(ORDER_STATUSES) });

interface OrderRow {
  id: number;
  user_id: number;
  customer: string;
  status: Status;
  location: string;
  notes: string;
  total_cents: number;
  created_at: string;
  updated_at: string;
  item_count: number;
}

const toOrder = (o: OrderRow) => ({
  id: o.id,
  customer: o.customer,
  status: o.status,
  location: o.location,
  notes: o.notes,
  totalCents: o.total_cents,
  itemCount: o.item_count,
  createdAt: o.created_at,
  updatedAt: o.updated_at,
});

const SELECT = `
  SELECT o.*, u.name AS customer,
         (SELECT COALESCE(SUM(qty),0) FROM order_items WHERE order_id = o.id) AS item_count
    FROM orders o JOIN users u ON u.id = o.user_id`;

export function orderRoutes({ db, hub }: AppContext) {
  const r = Router();

  r.get("/", requirePermission("orders:read", "orders:read:own"), (req, res) => {
    const q = listQuery.parse(req.query);
    const where: string[] = [];
    const args: (string | number)[] = [];
    // Customers only ever see their own rows; the scope is enforced in SQL, not in the UI.
    if (!hasPermission(req.user!.role, "orders:read")) {
      where.push("o.user_id = ?");
      args.push(req.user!.id);
    }
    if (q.status) {
      where.push("o.status = ?");
      args.push(q.status);
    }
    if (q.before) {
      where.push("o.id < ?");
      args.push(q.before);
    }
    const sql = `${SELECT} ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY o.id DESC LIMIT ?`;
    const rows = db.prepare(sql).all(...args, q.limit + 1) as unknown as OrderRow[];
    const page = rows.slice(0, q.limit).map(toOrder);
    res.json({ orders: page, nextBefore: rows.length > q.limit ? page.at(-1)!.id : null });
  });

  r.get("/:id", requirePermission("orders:read", "orders:read:own"), (req, res) => {
    const orderId = id.parse(req.params.id);
    const row = db.prepare(`${SELECT} WHERE o.id = ?`).get(orderId) as OrderRow | undefined;
    // 404 (not 403) for other people's orders, so ids can't be probed.
    if (!row || (!hasPermission(req.user!.role, "orders:read") && row.user_id !== req.user!.id)) {
      throw new HttpError(404, "not_found", "Order not found.");
    }
    const items = db
      .prepare(
        `SELECT m.id, m.name, oi.qty, oi.unit_price_cents AS unitPriceCents
           FROM order_items oi JOIN menu_items m ON m.id = oi.menu_item_id WHERE oi.order_id = ?`,
      )
      .all(orderId);
    res.json({ order: { ...toOrder(row), items } });
  });

  r.post("/", requirePermission("orders:create"), (req, res) => {
    const body = createBody.parse(req.body);

    const order = transaction(db, () => {
      // Prices always come from the database, never from the client.
      const priceOf = db.prepare("SELECT price_cents FROM menu_items WHERE id = ? AND active = 1");
      const merged = new Map<number, number>();
      for (const it of body.items) merged.set(it.menuItemId, (merged.get(it.menuItemId) ?? 0) + it.qty);

      let total = 0;
      const lines: [number, number, number][] = [];
      for (const [menuId, qty] of merged) {
        if (qty > 20) throw new HttpError(400, "qty_too_large", "At most 20 of one item per order.");
        const row = priceOf.get(menuId) as { price_cents: number } | undefined;
        if (!row) throw new HttpError(400, "unknown_item", `Menu item ${menuId} is not available.`);
        total += row.price_cents * qty;
        lines.push([menuId, qty, row.price_cents]);
      }

      const { lastInsertRowid } = db
        .prepare("INSERT INTO orders (user_id, status, location, notes, total_cents) VALUES (?, 'received', ?, ?, ?)")
        .run(req.user!.id, body.location, body.notes, total);
      const ins = db.prepare("INSERT INTO order_items (order_id, menu_item_id, qty, unit_price_cents) VALUES (?, ?, ?, ?)");
      for (const l of lines) ins.run(lastInsertRowid, ...l);
      return db.prepare(`${SELECT} WHERE o.id = ?`).get(lastInsertRowid) as unknown as OrderRow;
    });

    audit(db, { actorId: req.user!.id, action: "order.created", target: `order:${order.id}`, ip: req.ip });
    hub.broadcastToStaff({ type: "order.created", order: toOrder(order) });
    res.status(201).json({ order: toOrder(order) });
  });

  r.patch("/:id/status", requirePermission("orders:update"), (req, res) => {
    const orderId = id.parse(req.params.id);
    const { status } = statusBody.parse(req.body);
    const current = db.prepare("SELECT status FROM orders WHERE id = ?").get(orderId) as { status: Status } | undefined;
    if (!current) throw new HttpError(404, "not_found", "Order not found.");
    if (!TRANSITIONS[current.status].includes(status)) {
      throw new HttpError(409, "invalid_transition", `Cannot move an order from ${current.status} to ${status}.`, {
        allowed: TRANSITIONS[current.status],
      });
    }
    db.prepare("UPDATE orders SET status = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?").run(
      status,
      orderId,
    );
    const row = db.prepare(`${SELECT} WHERE o.id = ?`).get(orderId) as unknown as OrderRow;
    audit(db, {
      actorId: req.user!.id,
      action: "order.status_changed",
      target: `order:${orderId}`,
      meta: { from: current.status, to: status },
      ip: req.ip,
    });
    hub.broadcastToStaff({ type: "order.updated", order: toOrder(row) });
    res.json({ order: toOrder(row) });
  });

  return r;
}
