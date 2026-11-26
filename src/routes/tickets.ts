import { Router } from "express";
import { z } from "zod";
import type { AppContext } from "../app.js";
import type { DB } from "../db/index.js";
import { audit } from "../db/index.js";
import { HttpError } from "../errors.js";
import { hasPermission, requirePermission, type Role } from "../auth/permissions.js";
import { id, text } from "../security/sanitize.js";

const createBody = z.strictObject({ subject: text(120, { min: 3 }), message: text(2000, { multiline: true }) });
const statusBody = z.strictObject({ status: z.enum(["open", "closed"]) });

/** Shared with the WebSocket server: can this user see / post to this ticket? */
export function canAccessTicket(db: DB, user: { id: number; role: Role }, ticketId: number) {
  const t = db.prepare("SELECT user_id FROM tickets WHERE id = ?").get(ticketId) as { user_id: number } | undefined;
  if (!t) return false;
  return hasPermission(user.role, "tickets:read") || t.user_id === user.id;
}

export function insertMessage(db: DB, ticketId: number, userId: number, body: string) {
  const { lastInsertRowid } = db
    .prepare("INSERT INTO messages (ticket_id, user_id, body) VALUES (?, ?, ?)")
    .run(ticketId, userId, body);
  return db
    .prepare(
      `SELECT m.id, m.ticket_id AS ticketId, m.body, m.created_at AS createdAt,
              u.id AS authorId, u.name AS author, u.role AS authorRole
         FROM messages m JOIN users u ON u.id = m.user_id WHERE m.id = ?`,
    )
    .get(lastInsertRowid) as Record<string, unknown>;
}

export function ticketRoutes({ db, hub }: AppContext) {
  const r = Router();

  r.get("/", requirePermission("tickets:read", "tickets:read:own"), (req, res) => {
    const all = hasPermission(req.user!.role, "tickets:read");
    const tickets = db
      .prepare(
        `SELECT t.id, t.subject, t.status, t.created_at AS createdAt, u.name AS customer,
                (SELECT COUNT(*) FROM messages WHERE ticket_id = t.id) AS messageCount,
                (SELECT body FROM messages WHERE ticket_id = t.id ORDER BY id DESC LIMIT 1) AS lastMessage
           FROM tickets t JOIN users u ON u.id = t.user_id
          ${all ? "" : "WHERE t.user_id = ?"}
          ORDER BY t.status = 'closed', t.id DESC LIMIT 100`,
      )
      .all(...(all ? [] : [req.user!.id]));
    res.json({ tickets });
  });

  r.post("/", requirePermission("tickets:create"), (req, res) => {
    const body = createBody.parse(req.body);
    const { lastInsertRowid } = db
      .prepare("INSERT INTO tickets (user_id, subject) VALUES (?, ?)")
      .run(req.user!.id, body.subject);
    const ticketId = Number(lastInsertRowid);
    insertMessage(db, ticketId, req.user!.id, body.message);
    audit(db, { actorId: req.user!.id, action: "ticket.created", target: `ticket:${ticketId}`, ip: req.ip });
    hub.broadcastToStaff({ type: "ticket.created", ticketId });
    res.status(201).json({ ticket: { id: ticketId, subject: body.subject, status: "open" } });
  });

  r.get("/:id/messages", requirePermission("tickets:read", "tickets:read:own"), (req, res) => {
    const ticketId = id.parse(req.params.id);
    if (!canAccessTicket(db, req.user!, ticketId)) throw new HttpError(404, "not_found", "Ticket not found.");
    const messages = db
      .prepare(
        `SELECT m.id, m.ticket_id AS ticketId, m.body, m.created_at AS createdAt,
                u.id AS authorId, u.name AS author, u.role AS authorRole
           FROM messages m JOIN users u ON u.id = m.user_id
          WHERE m.ticket_id = ? ORDER BY m.id LIMIT 500`,
      )
      .all(ticketId);
    res.json({ messages });
  });

  r.patch("/:id", requirePermission("tickets:update"), (req, res) => {
    const ticketId = id.parse(req.params.id);
    const { status } = statusBody.parse(req.body);
    const { changes } = db.prepare("UPDATE tickets SET status = ? WHERE id = ?").run(status, ticketId);
    if (!changes) throw new HttpError(404, "not_found", "Ticket not found.");
    audit(db, { actorId: req.user!.id, action: "ticket.status", target: `ticket:${ticketId}`, meta: { status }, ip: req.ip });
    res.json({ ticket: { id: ticketId, status } });
  });

  return r;
}
