import { Router } from "express";
import { z } from "zod";
import type { AppContext } from "../app.js";
import { audit } from "../db/index.js";
import { HttpError } from "../errors.js";
import { requirePermission, ROLES } from "../auth/permissions.js";
import { destroyUserSessions } from "../auth/sessions.js";
import { id, text } from "../security/sanitize.js";

const listQuery = z.object({
  q: text(80, { min: 0 }).optional(),
  role: z.enum(ROLES).optional(),
});

const updateBody = z
  .strictObject({ role: z.enum(ROLES).optional(), disabled: z.boolean().optional() })
  .refine((b) => b.role !== undefined || b.disabled !== undefined, "Nothing to update.");

export function userRoutes({ db }: AppContext) {
  const r = Router();

  r.get("/", requirePermission("users:read"), (req, res) => {
    const { q, role } = listQuery.parse(req.query);
    const where: string[] = [];
    const args: string[] = [];
    if (q) {
      // Escape LIKE wildcards so user input is matched literally.
      const like = `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
      where.push("(name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\')");
      args.push(like, like);
    }
    if (role) {
      where.push("role = ?");
      args.push(role);
    }
    const users = db
      .prepare(
        `SELECT id, email, name, role, disabled, created_at AS createdAt, last_login_at AS lastLoginAt,
                (sso_subject IS NOT NULL) AS sso
           FROM users ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY id LIMIT 200`,
      )
      .all(...args)
      .map((u) => ({ ...u, disabled: Boolean(u.disabled), sso: Boolean(u.sso) }));
    res.json({ users });
  });

  r.patch("/:id", requirePermission("users:manage"), (req, res) => {
    const userId = id.parse(req.params.id);
    const body = updateBody.parse(req.body);
    if (userId === req.user!.id) {
      throw new HttpError(409, "self_change", "You can't change your own role or disable yourself.");
    }
    const target = db.prepare("SELECT id, role, disabled FROM users WHERE id = ?").get(userId) as
      | { id: number; role: string; disabled: number }
      | undefined;
    if (!target) throw new HttpError(404, "not_found", "User not found.");

    if (body.role !== undefined) db.prepare("UPDATE users SET role = ? WHERE id = ?").run(body.role, userId);
    if (body.disabled !== undefined) db.prepare("UPDATE users SET disabled = ? WHERE id = ?").run(Number(body.disabled), userId);
    // Permission changes take effect immediately: end the user's open sessions.
    destroyUserSessions(db, userId);

    audit(db, {
      actorId: req.user!.id,
      action: "user.updated",
      target: `user:${userId}`,
      meta: { from: { role: target.role, disabled: Boolean(target.disabled) }, to: body },
      ip: req.ip,
    });
    const user = db
      .prepare("SELECT id, email, name, role, disabled, created_at AS createdAt, last_login_at AS lastLoginAt FROM users WHERE id = ?")
      .get(userId) as Record<string, unknown>;
    res.json({ user: { ...user, disabled: Boolean(user.disabled) } });
  });

  return r;
}
