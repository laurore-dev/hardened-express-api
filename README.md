# hardened-express-api

A small Node.js + Express + TypeScript API that shows how I build back ends that are safe to put on the public internet: server-side sessions and OpenID Connect single sign-on, role-based permissions, strict input validation, rate limiting, a locked-down CORS/CSP/HSTS setup, an orders and support-ticket API on SQLite, a WebSocket support chat, structured logs with secret redaction, and 43 tests.

It is the back end for **[react-admin-dashboard](https://github.com/k9z7n7bnjg-cloud/react-admin-dashboard)**.

> **About this repo.** It's a clean-room "mini" version of patterns I use in production on [vanerxa.com](https://vanerxa.com) (my web studio's platform and admin dashboard) and on a multi-location restaurant ordering site. No code, data, endpoints or configuration from those systems is included. All demo data is fictional and uses `example.com` addresses.

![Support chat running against this API](docs/screenshots/support-chat.png)

## What it shows

| Area | How it's done here | Where |
| --- | --- | --- |
| **Sessions** | Opaque 256-bit session id in an `HttpOnly`, `SameSite=Lax` cookie (`__Host-` prefix in production). Only its SHA-256 is stored. Idle and absolute timeouts. New id on every login (no session fixation). | [`src/auth/sessions.ts`](src/auth/sessions.ts) |
| **Single sign-on** | OpenID Connect authorization-code flow with PKCE (S256), `state` and `nonce`. ID token signature, issuer, audience and expiry checked against the IdP's JWKS. Works with Entra ID, Google, Okta, Auth0 or Keycloak. Comes with a dev-only mock IdP so the full flow runs locally and in tests. | [`src/auth/sso.ts`](src/auth/sso.ts), [`dev/mock-idp.ts`](dev/mock-idp.ts) |
| **Passwords** | bcrypt (cost 12). Unknown emails are still checked against a dummy hash, so response timing doesn't reveal which accounts exist. Wrong password and unknown user get the same error. | [`src/auth/passwords.ts`](src/auth/passwords.ts) |
| **Permissions (RBAC)** | `resource:action[:scope]` strings with `*` and `namespace:*` wildcards. The `:own` scope is enforced in SQL. Other people's rows return 404, not 403, so ids can't be probed. Changing a user's role ends their sessions. | [`src/auth/permissions.ts`](src/auth/permissions.ts) |
| **CSRF** | Double-submit token (cookie + `X-CSRF-Token` header, constant-time compare), plus an Origin allowlist check on every state-changing request. | [`src/security/csrf.ts`](src/security/csrf.ts), [`src/app.ts`](src/app.ts) |
| **Validation and sanitization** | Every body, query and param is parsed with Zod strict schemas (unknown fields like a client-sent price are rejected). Free text is NFC-normalized, and control, zero-width, bidi-override and markup characters are stripped. 32 KB body limit. Simple query parser, so no `?a[b]=` objects. LIKE wildcards are escaped. | [`src/security/sanitize.ts`](src/security/sanitize.ts) |
| **Rate limiting** | Per-key limiter with an escalating block: login allows 5 tries per 15 minutes per IP and email, and the block grows to up to 30 minutes. A global per-IP limit sits on top. Sends `RateLimit-*` and `Retry-After` headers. | [`src/security/rateLimit.ts`](src/security/rateLimit.ts) |
| **Security headers** | Helmet with a `default-src 'none'; frame-ancestors 'none'` CSP (this server only returns JSON and images), HSTS with preload in production, COOP/CORP, `Referrer-Policy: no-referrer`, `Permissions-Policy`, no `X-Powered-By`, and `Cache-Control: no-store` on API responses. | [`src/security/headers.ts`](src/security/headers.ts) |
| **CORS** | Credentialed CORS restricted to an explicit allowlist. The app refuses to start in production without one. | [`src/security/headers.ts`](src/security/headers.ts), [`src/config.ts`](src/config.ts) |
| **Orders API** | Server-side prices and totals, a status workflow (`received → preparing → ready → completed`, or `cancelled`) that returns 409 for illegal moves, keyset pagination, and transactions. | [`src/routes/orders.ts`](src/routes/orders.ts) |
| **WebSocket chat** | `/ws/chat` reuses the session cookie for auth and checks `Origin` (blocks cross-site WebSocket hijacking). Messages are size-capped and schema-validated, each connection is flood-limited, room access is checked per ticket, and a heartbeat drops dead connections. New orders are pushed to staff dashboards over the same socket. | [`src/ws/chat.ts`](src/ws/chat.ts) |
| **Media** | Images are served with a strong ETag, 304 support and long cache lifetimes (like a CDN subdomain), plus a `sandbox` CSP so an SVG can never run script. Only files that exist at startup can be served, so there's no path traversal. | [`src/routes/misc.ts`](src/routes/misc.ts) |
| **Logs and audit** | pino JSON logs with a request id on every line. Cookies, auth headers, passwords, tokens and OAuth `code`/`state` values are redacted. Logins, role changes and order changes are written to an audit table. Clients never see stack traces. | [`src/logger.ts`](src/logger.ts), [`src/errors.ts`](src/errors.ts) |
| **Config** | All settings come from environment variables, validated with Zod at startup. Production refuses demo data and refuses to run without a CORS allowlist. | [`src/config.ts`](src/config.ts) |

The database uses Node's built-in `node:sqlite`, so there are no native modules to compile.

## Run it

Requires **Node.js 22.12+**.

```bash
npm install
cp .env.example .env        # local demo values only
npm run dev                 # API on http://127.0.0.1:4000
```

Optional, to try single sign-on locally, start the bundled mock identity provider in a second terminal:

```bash
npm run mock-idp            # dev-only OIDC provider on http://127.0.0.1:4001
```

Then start the [dashboard](https://github.com/k9z7n7bnjg-cloud/react-admin-dashboard) and open http://localhost:5173.

Demo accounts (fictional, created on first boot, password `demo-password-123` from `.env.example`):

| Email | Role |
| --- | --- |
| `admin@example.com` | admin: everything, including user management and the audit log |
| `staff@example.com` | staff: orders, tickets, analytics, read-only users |
| `customer@example.com` | customer: own orders, own tickets, place orders |

### Try it with curl

```bash
# 1. get a CSRF token (sets the csrf cookie)
curl -c jar -b jar http://127.0.0.1:4000/api/auth/csrf
# 2. log in (send the token back in the header)
curl -c jar -b jar -H "Origin: http://localhost:5173" -H "Content-Type: application/json" \
  -H "X-CSRF-Token: <token from step 1>" \
  -d '{"email":"staff@example.com","password":"demo-password-123"}' http://127.0.0.1:4000/api/auth/login
# 3. call a protected route
curl -b jar http://127.0.0.1:4000/api/analytics/summary
```

## Tests

```bash
npm test          # 43 tests (Vitest + Supertest + a real WebSocket server)
npm run typecheck
```

The tests cover headers, CORS, CSRF, body limits, validation errors, login, brute-force lockout, session hashing, fixation and idle expiry, RBAC, own-row scoping, order pricing and workflow, pagination, analytics, media caching and traversal, the full OIDC flow against the mock IdP (including a state mismatch), and WebSocket auth, origin checks, room permissions and sanitization.

## API

| Method | Path | Permission |
| --- | --- | --- |
| GET | `/health` | public |
| GET | `/api/auth/csrf`, `/api/auth/providers` | public |
| POST | `/api/auth/login`, `/api/auth/logout` | public / signed in |
| GET | `/api/auth/me` | signed in |
| GET | `/api/auth/sso/start`, `/api/auth/sso/callback` | public (when SSO is configured) |
| GET | `/api/orders`, `/api/orders/:id` | `orders:read` or `orders:read:own` |
| POST | `/api/orders` | `orders:create` |
| PATCH | `/api/orders/:id/status` | `orders:update` |
| GET | `/api/users` | `users:read` |
| PATCH | `/api/users/:id` | `users:manage` |
| GET / POST | `/api/tickets` | `tickets:read(:own)` / `tickets:create` |
| GET | `/api/tickets/:id/messages` | ticket owner or `tickets:read` |
| PATCH | `/api/tickets/:id` | `tickets:update` |
| GET | `/api/menu` | `menu:read` |
| GET | `/api/analytics/summary` | `analytics:read` |
| GET | `/api/audit` | `audit:read` |
| GET | `/media/:file` | public, cached |
| WS | `/ws/chat` | signed in, allowed Origin |

More detail on the design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Production notes

- Set `NODE_ENV=production`, `SEED_DEMO_DATA=false`, a real `CORS_ORIGINS`, and `TRUST_PROXY` to match your proxy chain (for example `1` behind Cloudflare or nginx).
- Serve over HTTPS. HSTS and `__Host-` cookies switch on automatically in production.
- The rate limiter keeps its state in memory. With more than one instance, back it with Redis.
- SQLite in WAL mode is fine for one instance. For more, swap `src/db` for Postgres or MySQL. The routes only use plain SQL.

## License

[MIT](LICENSE)
