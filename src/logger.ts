import pino from "pino";

/**
 * Structured JSON logs. Anything that could hold a credential is redacted
 * before it is written, so logs can be shipped to a log center safely.
 */
export const REDACT_PATHS = [
  "req.headers.cookie",
  "req.headers.authorization",
  "req.headers['x-csrf-token']",
  "res.headers['set-cookie']",
  "*.password",
  "*.token",
  "*.code_verifier",
  "*.client_secret",
];

const QUERY_SECRET = /([?&](?:code|state|token|password|secret|sig|signature)=)[^&#\s]+/gi;

/** Strips secret-looking query params from a URL before it is logged. */
export function redactUrl(url: string): string {
  return url.replace(QUERY_SECRET, "$1[redacted]");
}

export function createLogger(level: string) {
  return pino({
    level,
    base: { service: "hardened-express-api" },
    redact: { paths: REDACT_PATHS, censor: "[redacted]" },
    timestamp: pino.stdTimeFunctions.isoTime,
  });
}

export type Logger = ReturnType<typeof createLogger>;
