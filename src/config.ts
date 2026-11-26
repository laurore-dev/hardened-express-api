import { z } from "zod";

/**
 * All configuration comes from environment variables and is validated once at
 * startup. A bad value fails fast instead of surfacing as a runtime surprise.
 */
const csv = z
  .string()
  .default("")
  .transform((s) =>
    s
      .split(",")
      .map((v) => v.trim())
      .filter(Boolean),
  );

const bool = (fallback: boolean) =>
  z
    .enum(["true", "false", "1", "0"])
    .optional()
    .transform((v) => (v === undefined ? fallback : v === "true" || v === "1"));

const schema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  HOST: z.string().default("127.0.0.1"),
  DATABASE_FILE: z.string().default("./data/app.db"),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]).default("info"),

  /** Front-end origins allowed by CORS and by the WebSocket Origin check. */
  CORS_ORIGINS: csv,
  /** Where the browser is sent after SSO completes. */
  APP_URL: z.url().default("http://localhost:5173"),
  /** Number of reverse proxies in front of the app (Cloudflare, nginx...). */
  TRUST_PROXY: z.coerce.number().int().min(0).max(5).default(0),

  SESSION_IDLE_MINUTES: z.coerce.number().int().min(5).max(24 * 60).default(60),
  SESSION_ABSOLUTE_HOURS: z.coerce.number().int().min(1).max(24 * 30).default(12),

  /** Seeds fictional demo users/orders on first boot. Refused in production. */
  SEED_DEMO_DATA: bool(true),
  DEMO_PASSWORD: z.string().min(12).default("demo-password-123"),

  // Optional OpenID Connect single sign-on (any standards-compliant IdP).
  OIDC_ISSUER: z.url().optional(),
  OIDC_CLIENT_ID: z.string().optional(),
  OIDC_CLIENT_SECRET: z.string().optional(),
  OIDC_REDIRECT_URI: z.url().optional(),
});

export type Config = z.infer<typeof schema> & {
  isProd: boolean;
  sso: { issuer: string; clientId: string; clientSecret: string; redirectUri: string } | null;
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`Invalid configuration: ${issues}`);
  }
  const c = parsed.data;
  const isProd = c.NODE_ENV === "production";

  if (isProd && c.SEED_DEMO_DATA) {
    throw new Error("SEED_DEMO_DATA must be false in production");
  }
  if (isProd && c.CORS_ORIGINS.length === 0) {
    throw new Error("CORS_ORIGINS must list the front-end origin(s) in production");
  }

  const ssoParts = [c.OIDC_ISSUER, c.OIDC_CLIENT_ID, c.OIDC_CLIENT_SECRET, c.OIDC_REDIRECT_URI];
  const sso = ssoParts.every(Boolean)
    ? {
        issuer: c.OIDC_ISSUER!,
        clientId: c.OIDC_CLIENT_ID!,
        clientSecret: c.OIDC_CLIENT_SECRET!,
        redirectUri: c.OIDC_REDIRECT_URI!,
      }
    : null;

  return {
    ...c,
    CORS_ORIGINS: c.CORS_ORIGINS.length ? c.CORS_ORIGINS : ["http://localhost:5173"],
    isProd,
    sso,
  };
}
