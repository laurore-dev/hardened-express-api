import type { Request, RequestHandler } from "express";

export interface RateLimitOptions {
  /** Window length in ms. */
  windowMs: number;
  /** Requests allowed per window per key. */
  max: number;
  /**
   * Maximum temporary block once a key goes over the limit. The block grows
   * with how far over the limit the caller went, so a brief burst costs a
   * few seconds while a sustained brute-force attempt is locked out longer.
   */
  maxBlockMs?: number;
  key?: (req: Request) => string;
  name: string;
}

interface Bucket {
  count: number;
  resetAt: number;
  blockedUntil: number;
}

/**
 * In-memory fixed-window limiter with escalating blocks. One process only;
 * behind a load balancer you would back this with Redis instead.
 */
export function rateLimit(opts: RateLimitOptions): RequestHandler & { reset(): void } {
  const buckets = new Map<string, Bucket>();
  const keyOf = opts.key ?? ((req: Request) => req.ip ?? "unknown");
  const maxBlockMs = opts.maxBlockMs ?? 0;

  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [k, b] of buckets) if (b.resetAt < now && b.blockedUntil < now) buckets.delete(k);
  }, Math.max(opts.windowMs, 30_000));
  sweep.unref();

  const handler: RequestHandler = (req, res, next) => {
    const now = Date.now();
    const key = `${opts.name}:${keyOf(req)}`;
    let b = buckets.get(key);
    if (!b || b.resetAt <= now) {
      b = { count: 0, resetAt: now + opts.windowMs, blockedUntil: b?.blockedUntil ?? 0 };
      buckets.set(key, b);
    }
    b.count++;

    if (b.count > opts.max && maxBlockMs > 0) {
      const over = b.count - opts.max;
      b.blockedUntil = Math.max(b.blockedUntil, now + Math.min(maxBlockMs, over * Math.min(opts.windowMs, 60_000)));
    }

    const limited = b.count > opts.max || b.blockedUntil > now;
    res.setHeader("RateLimit-Limit", String(opts.max));
    res.setHeader("RateLimit-Remaining", String(Math.max(0, opts.max - b.count)));
    res.setHeader("RateLimit-Reset", String(Math.ceil((b.resetAt - now) / 1000)));

    if (!limited) return next();

    const retryAfter = Math.ceil((Math.max(b.resetAt, b.blockedUntil) - now) / 1000);
    res.setHeader("Retry-After", String(retryAfter));
    req.log?.warn({ limiter: opts.name, key: keyOf(req), count: b.count }, "rate limited");
    res.status(429).json({
      error: { code: "rate_limited", message: "Too many requests. Try again shortly.", retryAfter, requestId: req.id },
    });
  };

  return Object.assign(handler, { reset: () => buckets.clear() });
}
