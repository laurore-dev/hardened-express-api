import { randomBytes, timingSafeEqual } from "node:crypto";
import type { RequestHandler } from "express";
import type { Config } from "../config.js";
import { HttpError } from "../errors.js";

const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);
export const CSRF_HEADER = "x-csrf-token";

export function csrfCookieName(config: Config) {
  return config.isProd ? "__Host-csrf" : "csrf";
}

function safeEqual(a: string, b: string) {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/**
 * Double-submit CSRF protection. The token lives in a readable cookie; the
 * SPA copies it into the `X-CSRF-Token` header. A cross-site page can make
 * the browser send the cookie but cannot read it, so it can't forge the header.
 * Combined with SameSite=Lax session cookies and a strict CORS allowlist.
 */
export function csrf(config: Config): RequestHandler {
  const name = csrfCookieName(config);
  return (req, res, next) => {
    let token: string | undefined = req.cookies?.[name];
    if (!token) {
      token = randomBytes(32).toString("base64url");
      res.cookie(name, token, { httpOnly: false, secure: config.isProd, sameSite: "strict", path: "/" });
      req.cookies[name] = token;
    }
    if (SAFE.has(req.method)) return next();

    const sent = req.get(CSRF_HEADER);
    if (typeof sent !== "string" || !safeEqual(sent, token)) {
      return next(new HttpError(403, "csrf_invalid", "CSRF token missing or invalid."));
    }
    next();
  };
}
