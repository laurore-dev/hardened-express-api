import type { RequestHandler } from "express";
import { HttpError } from "../errors.js";

export type Role = "admin" | "staff" | "customer";
export const ROLES: readonly Role[] = ["admin", "staff", "customer"];

/**
 * Permission strings are `resource:action[:scope]`.
 *  - "*"          grants everything (admin only)
 *  - "orders:*"   grants every permission in the orders namespace
 *  - ":own" scope means "only rows that belong to the caller"
 * A namespace wildcard never leaks into another namespace: "admin:*" does
 * not match "orders:read".
 */
export const ROLE_PERMISSIONS: Record<Role, readonly string[]> = {
  admin: ["*"],
  staff: [
    "orders:read",
    "orders:update",
    "tickets:*",
    "menu:read",
    "users:read",
    "analytics:read",
  ],
  customer: [
    "orders:read:own",
    "orders:create",
    "tickets:read:own",
    "tickets:create",
    "tickets:reply:own",
    "menu:read",
  ],
};

export function permissionsFor(role: Role): readonly string[] {
  return ROLE_PERMISSIONS[role] ?? [];
}

export function hasPermission(role: Role, needed: string): boolean {
  for (const granted of permissionsFor(role)) {
    if (granted === "*" || granted === needed) return true;
    if (granted.endsWith(":*") && needed.startsWith(granted.slice(0, -1))) return true;
  }
  return false;
}

/** Route guard: 401 when signed out, 403 when the role lacks every listed permission. */
export function requirePermission(...anyOf: string[]): RequestHandler {
  return (req, _res, next) => {
    if (!req.user) return next(new HttpError(401, "unauthenticated", "Sign in required."));
    if (anyOf.some((p) => hasPermission(req.user!.role, p))) return next();
    req.log.warn({ userId: req.user.id, role: req.user.role, needed: anyOf }, "permission denied");
    next(new HttpError(403, "forbidden", "You do not have permission to do that."));
  };
}
