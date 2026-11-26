import helmet from "helmet";
import cors from "cors";
import type { RequestHandler } from "express";
import type { Config } from "../config.js";

/**
 * This server only returns JSON and images, so its CSP can be locked down
 * completely: nothing may load, nothing may frame it. HSTS is only sent in
 * production (over HTTPS) so local http:// development keeps working.
 */
export function securityHeaders(config: Config): RequestHandler {
  return helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'none'"],
        formAction: ["'none'"],
      },
    },
    strictTransportSecurity: config.isProd ? { maxAge: 63_072_000, includeSubDomains: true, preload: true } : false,
    crossOriginResourcePolicy: { policy: "same-site" },
    crossOriginOpenerPolicy: { policy: "same-origin" },
    referrerPolicy: { policy: "no-referrer" },
    xFrameOptions: { action: "deny" },
  });
}

/** Extra header helmet doesn't set: turn off powerful browser features. */
export const permissionsPolicy: RequestHandler = (_req, res, next) => {
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  next();
};

/** Credentialed CORS restricted to an explicit allowlist; no wildcard. */
export function corsPolicy(config: Config): RequestHandler {
  const allowed = new Set(config.CORS_ORIGINS);
  return cors({
    origin(origin, cb) {
      // Same-origin and non-browser requests send no Origin header.
      if (!origin || allowed.has(origin)) return cb(null, true);
      cb(null, false);
    },
    credentials: true,
    methods: ["GET", "POST", "PATCH", "DELETE"],
    allowedHeaders: ["Content-Type", "X-CSRF-Token", "X-Request-Id"],
    exposedHeaders: ["X-Request-Id", "Retry-After"],
    maxAge: 600,
  });
}
