import express, { type RequestHandler } from "express";
import cookieParser from "cookie-parser";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import type { Config } from "./config.js";
import type { DB } from "./db/index.js";
import { createLogger, redactUrl, type Logger } from "./logger.js";
import { errorHandler, HttpError, notFound } from "./errors.js";
import { corsPolicy, permissionsPolicy, securityHeaders } from "./security/headers.js";
import { csrf } from "./security/csrf.js";
import { rateLimit } from "./security/rateLimit.js";
import { resolveSession, sessionCookieName } from "./auth/sessions.js";
import { createSsoClient, type SsoClient } from "./auth/sso.js";
import { authRoutes } from "./routes/auth.js";
import { orderRoutes } from "./routes/orders.js";
import { userRoutes } from "./routes/users.js";
import { ticketRoutes } from "./routes/tickets.js";
import { analyticsRoutes, auditRoutes, mediaHandler, menuRoutes } from "./routes/misc.js";
import { ChatHub } from "./ws/chat.js";

export interface AppContext {
  db: DB;
  config: Config;
  logger: Logger;
  hub: ChatHub;
  sso: SsoClient | null;
  limiters: { reset(): void }[];
}

const MEDIA_DIR = fileURLToPath(new URL("../media", import.meta.url));

export function createApp(opts: { db: DB; config: Config; logger?: Logger; fetch?: typeof fetch }) {
  const { db, config } = opts;
  const logger = opts.logger ?? createLogger(config.LOG_LEVEL);
  const ctx: AppContext = {
    db,
    config,
    logger,
    hub: new ChatHub(),
    sso: config.sso ? createSsoClient(config.sso, opts.fetch) : null,
    limiters: [],
  };

  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", config.TRUST_PROXY); // so req.ip is the real client behind Cloudflare/nginx
  app.set("query parser", "simple"); // no nested objects from ?a[b]=c

  // Request id + structured access log.
  app.use((req, res, next) => {
    const incoming = req.get("x-request-id");
    req.id = incoming && /^[\w-]{8,64}$/.test(incoming) ? incoming : randomUUID();
    req.log = logger.child({ reqId: req.id });
    res.setHeader("X-Request-Id", req.id);
    const start = process.hrtime.bigint();
    res.on("finish", () => {
      req.log.info(
        {
          method: req.method,
          url: redactUrl(req.originalUrl),
          status: res.statusCode,
          ms: Number((process.hrtime.bigint() - start) / 1_000_000n),
          userId: req.user?.id,
          ip: req.ip,
        },
        "request",
      );
    });
    next();
  });

  app.use(securityHeaders(config));
  app.use(permissionsPolicy);
  app.use(corsPolicy(config));

  // Refuse state-changing requests from origins outside the allowlist, even
  // though CORS would already hide the response from them.
  const allowed = new Set(config.CORS_ORIGINS);
  const originGuard: RequestHandler = (req, _res, next) => {
    const origin = req.get("origin");
    if (["GET", "HEAD", "OPTIONS"].includes(req.method) || !origin || allowed.has(origin)) return next();
    next(new HttpError(403, "origin_not_allowed", "Origin not allowed."));
  };
  app.use(originGuard);

  // Global per-IP limit; login has a much stricter one of its own.
  const globalLimiter = rateLimit({ name: "global", windowMs: 60_000, max: 300 });
  ctx.limiters.push(globalLimiter);
  app.use(globalLimiter);

  app.use(express.json({ limit: "32kb", strict: true }));
  app.use(cookieParser());

  app.get("/health", (_req, res) => {
    db.prepare("SELECT 1").get();
    res.json({ ok: true });
  });
  app.get("/media/:file", mediaHandler(MEDIA_DIR));

  // Session lookup for every API request (sets req.user when signed in).
  const cookieName = sessionCookieName(config);
  app.use("/api", (req, _res, next) => {
    const s = resolveSession(db, config, req.cookies?.[cookieName]);
    if (s) {
      req.user = s.user;
      req.sessionHash = s.idHash;
      req.log = req.log.child({ userId: s.user.id });
    }
    next();
  });
  app.use("/api", (_req, res, next) => {
    res.setHeader("Cache-Control", "no-store"); // API responses can contain personal data
    next();
  });
  app.use("/api", csrf(config));

  app.use("/api/auth", authRoutes(ctx));
  app.use("/api/orders", orderRoutes(ctx));
  app.use("/api/users", userRoutes(ctx));
  app.use("/api/tickets", ticketRoutes(ctx));
  app.use("/api/menu", menuRoutes(ctx));
  app.use("/api/analytics", analyticsRoutes(ctx));
  app.use("/api/audit", auditRoutes(ctx));

  app.use(notFound);
  app.use(errorHandler);

  return { app, ctx };
}
