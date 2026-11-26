import type { IncomingMessage, Server } from "node:http";
import type { Duplex } from "node:stream";
import { WebSocketServer, WebSocket } from "ws";
import { z } from "zod";
import type { AppContext } from "../app.js";
import { hasPermission } from "../auth/permissions.js";
import { resolveSession, sessionCookieName, type SessionUser } from "../auth/sessions.js";
import { canAccessTicket, insertMessage } from "../routes/tickets.js";
import { id, text } from "../security/sanitize.js";

const MAX_PAYLOAD = 4 * 1024;
const MSG_WINDOW_MS = 10_000;
const MSG_MAX = 10;

const inbound = z.discriminatedUnion("type", [
  z.strictObject({ type: z.literal("join"), ticketId: id }),
  z.strictObject({ type: z.literal("message"), ticketId: id, body: text(2000, { multiline: true }) }),
  z.strictObject({ type: z.literal("typing"), ticketId: id }),
]);

interface Client {
  ws: WebSocket;
  user: SessionUser;
  rooms: Set<number>;
  alive: boolean;
  sent: number[];
}

/** Fan-out hub. REST routes use it too (e.g. to push new orders to staff dashboards). */
export class ChatHub {
  readonly clients = new Set<Client>();

  broadcastToStaff(event: unknown) {
    const data = JSON.stringify(event);
    for (const c of this.clients) if (hasPermission(c.user.role, "orders:read")) c.ws.send(data);
  }

  broadcastToRoom(ticketId: number, event: unknown, except?: Client) {
    const data = JSON.stringify(event);
    for (const c of this.clients) if (c !== except && c.rooms.has(ticketId)) c.ws.send(data);
  }
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) {
      try {
        out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        /* ignore malformed cookie */
      }
    }
  }
  return out;
}

function reject(socket: Duplex, status: number, reason: string) {
  socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  socket.destroy();
}

/**
 * WebSocket endpoint at /ws/chat. The handshake is authenticated with the same
 * session cookie as the REST API and the Origin header is checked against the
 * CORS allowlist, which blocks cross-site WebSocket hijacking.
 */
export function attachChat(server: Server, ctx: AppContext) {
  const { db, config, hub, logger } = ctx;
  const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_PAYLOAD });
  const allowedOrigins = new Set(config.CORS_ORIGINS);

  server.on("upgrade", (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    const url = new URL(req.url ?? "/", "http://internal");
    if (url.pathname !== "/ws/chat") return reject(socket, 404, "Not Found");
    if (!req.headers.origin || !allowedOrigins.has(req.headers.origin)) return reject(socket, 403, "Forbidden");

    const session = resolveSession(db, config, parseCookies(req.headers.cookie)[sessionCookieName(config)]);
    if (!session) return reject(socket, 401, "Unauthorized");

    wss.handleUpgrade(req, socket, head, (ws) => {
      const client: Client = { ws, user: session.user, rooms: new Set(), alive: true, sent: [] };
      hub.clients.add(client);
      logger.info({ userId: client.user.id }, "ws connected");
      ws.send(JSON.stringify({ type: "hello", user: { id: client.user.id, name: client.user.name } }));

      ws.on("pong", () => (client.alive = true));
      ws.on("close", () => hub.clients.delete(client));
      ws.on("message", (raw, isBinary) => {
        if (isBinary) return ws.close(1003, "text only");

        // Per-connection flood control.
        const now = Date.now();
        client.sent = client.sent.filter((t) => now - t < MSG_WINDOW_MS);
        if (client.sent.length >= MSG_MAX) {
          ws.send(JSON.stringify({ type: "error", code: "rate_limited" }));
          return;
        }
        client.sent.push(now);

        let msg;
        try {
          msg = inbound.parse(JSON.parse(raw.toString()));
        } catch {
          ws.send(JSON.stringify({ type: "error", code: "invalid_message" }));
          return;
        }

        if (!canAccessTicket(db, client.user, msg.ticketId)) {
          ws.send(JSON.stringify({ type: "error", code: "forbidden", ticketId: msg.ticketId }));
          return;
        }

        if (msg.type === "join") {
          client.rooms.add(msg.ticketId);
          ws.send(JSON.stringify({ type: "joined", ticketId: msg.ticketId }));
        } else if (msg.type === "typing") {
          hub.broadcastToRoom(msg.ticketId, { type: "typing", ticketId: msg.ticketId, name: client.user.name }, client);
        } else {
          const status = db.prepare("SELECT status FROM tickets WHERE id = ?").get(msg.ticketId) as { status: string };
          if (status.status === "closed") {
            ws.send(JSON.stringify({ type: "error", code: "ticket_closed", ticketId: msg.ticketId }));
            return;
          }
          client.rooms.add(msg.ticketId);
          const saved = insertMessage(db, msg.ticketId, client.user.id, msg.body);
          hub.broadcastToRoom(msg.ticketId, { type: "message", message: saved });
        }
      });
    });
  });

  // Drop connections that stop answering pings (dead mobile networks etc.).
  const heartbeat = setInterval(() => {
    for (const c of hub.clients) {
      if (!c.alive) {
        c.ws.terminate();
        hub.clients.delete(c);
        continue;
      }
      c.alive = false;
      c.ws.ping();
    }
  }, 30_000);
  heartbeat.unref();

  return {
    close() {
      clearInterval(heartbeat);
      for (const c of hub.clients) c.ws.terminate();
      wss.close();
    },
  };
}
