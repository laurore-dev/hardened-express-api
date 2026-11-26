# Architecture

## Overview

```
Browser (react-admin-dashboard)
   │  same-origin: /api/*, /media/*, /ws/chat
   ▼
CDN / reverse proxy  (Vite proxy in dev; Cloudflare / nginx in production)
   │  TLS, HSTS, WAF, forwards X-Forwarded-For
   ▼
Express app (this repo)
   request id + access log ─► security headers ─► CORS allowlist ─► Origin guard
   ─► global rate limit ─► JSON body (32 KB) ─► cookies ─► session lookup ─► CSRF
   ─► route-level permission check ─► Zod validation ─► handler ─► error handler
   │                                                 │
   ▼                                                 ▼
node:sqlite (WAL)                          ChatHub (WebSocket fan-out)
users · sessions · orders · order_items    /ws/chat upgrade: Origin check + session cookie
menu_items · tickets · messages · audit_log
```

The browser only talks to one origin. Requests to `/api`, `/media` and `/ws` are routed to this service, so the session cookie stays first-party, `SameSite=Lax` works without exceptions, and the front end's CSP can stay at `connect-src 'self'`. This is how vanerxa.com is set up too, with separate api, cdn and chat subdomains behind Cloudflare. Here they're collapsed into one service to keep the demo small.

## Request pipeline

The order of the middleware in [`src/app.ts`](../src/app.ts) matters:

1. **Request id and access log.** Every response carries an `X-Request-Id`, and every log line includes it. Clients can quote the id when they report a problem.
2. **Security headers and CORS.** These run before anything can fail, so even error responses carry them.
3. **Origin guard.** POST, PATCH and DELETE requests whose `Origin` isn't on the allowlist get a 403. CORS alone only hides the response from the attacker; this stops the side effect.
4. **Global rate limit.** Runs before body parsing, so floods are cheap to reject.
5. **Session lookup.** Hashes the cookie, joins to the user row, and enforces idle and absolute expiry. Disabled users drop out right away.
6. **CSRF.** Double-submit token, checked on every unsafe method.
7. **Routes.** Each one declares its permission with `requirePermission(...)` and parses its input with a strict Zod schema before touching the database.
8. **Error handler.** `HttpError`s become `{ error: { code, message, requestId } }`, Zod errors become per-field messages, and anything else becomes a generic 500. The stack trace is logged and never sent to the client.

## Authentication

**Password login.** bcrypt runs against a dummy hash for unknown emails, so timing doesn't leak which accounts exist. The login rate limiter is keyed on IP plus email and escalates its block. Every login gets a fresh session id.

**Single sign-on.** [`src/auth/sso.ts`](../src/auth/sso.ts) is a small OIDC relying party:

1. `/api/auth/sso/start` creates `state`, `nonce` and a PKCE verifier, and stores them in a 10-minute `HttpOnly` cookie scoped to `/api/auth/sso`. It then redirects to the IdP.
2. The IdP redirects back to `/api/auth/sso/callback?code&state`. The app checks `state` against the cookie, exchanges the code (sending the client secret and the PKCE verifier), and verifies the ID token with the IdP's JWKS: signature, `iss`, `aud`, `exp` and `nonce`.
3. Accounts are matched on `issuer|sub`. An existing password account is only linked when the IdP says `email_verified: true`. Otherwise a new customer account is created, or the login is refused if the email is already taken.

`dev/mock-idp.ts` is a real (tiny) OIDC provider with RS256 keys and single-use, PKCE-checked codes. The tests use it, so the SSO path is covered end to end.

## Authorization

Permissions are strings like `orders:read`, `orders:read:own` and `tickets:*`. Roles map to lists of them in [`src/auth/permissions.ts`](../src/auth/permissions.ts). Rules:

- `*` matches everything. `ns:*` matches only inside its own namespace.
- `:own` is a data scope. The handler adds `WHERE user_id = ?` in SQL, so the scope can't be bypassed from the UI.
- Rows the caller can't see return **404**, not 403.
- Changing a role or disabling a user deletes that user's sessions, so the change takes effect immediately.

The dashboard mirrors the matching function only to decide what to show. The server is the only thing that enforces it.

## Data

Migrations are forward-only and tracked with `PRAGMA user_version`. Writes that touch several tables (orders plus their items) run in a single `BEGIN IMMEDIATE` transaction. Prices are always read from `menu_items` at order time and copied into `order_items.unit_price_cents`, so later price changes don't rewrite history. Order lists use keyset pagination (`?before=<id>`) instead of `OFFSET`.

## Real time

`/ws/chat` shares the HTTP server. On upgrade, the server checks the path, checks `Origin` against the CORS allowlist, and resolves the session from the cookie. Anything else gets an HTTP error before the WebSocket handshake. After that:

- Messages are capped at 4 KB, must be text, and must match a discriminated-union schema (`join`, `message` or `typing`).
- Each connection may send 10 messages per 10 seconds.
- Every action checks ticket access again, and closed tickets reject new messages.
- Messages are saved first, then broadcast to everyone in the ticket's room.
- A 30-second ping/pong heartbeat removes dead connections.
- REST handlers use the same hub to push `order.created` and `order.updated` events to staff.

## Logging

pino writes one JSON object per line, ready for any log pipeline. Redaction is configured centrally (cookies, `Authorization`, `X-CSRF-Token`, passwords, tokens, PKCE verifiers, client secrets), and URLs go through `redactUrl` before they're logged, so OAuth `code` and `state` never reach disk. Security-relevant events (failed logins, permission denials, rate-limit hits, SSO failures) are logged as warnings with the user id when there is one. Business events go to the `audit_log` table.

## Not included (on purpose)

The full production system also has a WAF rules engine, a Turnstile bot check, payment webhooks, TOTP 2FA, signed CDN URLs, backups and a logs center. They're left out to keep this repo small enough to read in one sitting.
