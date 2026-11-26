/**
 * A tiny OpenID Connect provider for local development and tests ONLY.
 * It signs in a fixed fictional user without asking for a password, so the
 * SSO flow can be exercised end-to-end without a real Entra ID / Google tenant.
 * Never deploy this.
 */
import express from "express";
import { createHash, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

export interface MockIdpOptions {
  port?: number;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  user?: { sub: string; email: string; name: string; email_verified: boolean };
}

export async function startMockIdp(opts: MockIdpOptions) {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(publicKey)), kid: "dev-key", alg: "RS256", use: "sig" };
  const user = opts.user ?? {
    sub: "mock-user-1",
    email: "sso.user@example.com",
    name: "Sky SSO",
    email_verified: true,
  };
  const codes = new Map<string, { challenge: string; nonce: string; redirectUri: string; exp: number }>();

  const app = express();
  app.use(express.urlencoded({ extended: false }));
  let issuer = "";

  app.get("/.well-known/openid-configuration", (_req, res) => {
    res.json({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      jwks_uri: `${issuer}/jwks`,
      response_types_supported: ["code"],
      code_challenge_methods_supported: ["S256"],
      id_token_signing_alg_values_supported: ["RS256"],
    });
  });

  app.get("/jwks", (_req, res) => {
    res.json({ keys: [jwk] });
  });

  app.get("/authorize", (req, res) => {
    const q = req.query as Record<string, string>;
    if (q.client_id !== opts.clientId || q.redirect_uri !== opts.redirectUri) {
      res.status(400).send("invalid client or redirect_uri");
      return;
    }
    if (q.response_type !== "code" || q.code_challenge_method !== "S256" || !q.code_challenge || !q.state) {
      res.status(400).send("PKCE (S256) and state are required");
      return;
    }
    const code = randomBytes(16).toString("hex");
    codes.set(code, { challenge: q.code_challenge, nonce: q.nonce ?? "", redirectUri: q.redirect_uri, exp: Date.now() + 60_000 });
    const back = new URL(opts.redirectUri);
    back.searchParams.set("code", code);
    back.searchParams.set("state", q.state);
    res.redirect(302, back.toString());
  });

  app.post("/token", async (req, res) => {
    const basic = Buffer.from(String(req.headers.authorization ?? "").replace(/^Basic /, ""), "base64").toString();
    if (basic !== `${opts.clientId}:${opts.clientSecret}`) {
      res.status(401).json({ error: "invalid_client" });
      return;
    }
    const entry = codes.get(String(req.body.code));
    codes.delete(String(req.body.code)); // codes are single use
    const challenge = createHash("sha256").update(String(req.body.code_verifier ?? "")).digest("base64url");
    if (!entry || entry.exp < Date.now() || entry.challenge !== challenge || entry.redirectUri !== req.body.redirect_uri) {
      res.status(400).json({ error: "invalid_grant" });
      return;
    }
    const idToken = await new SignJWT({ ...user, nonce: entry.nonce })
      .setProtectedHeader({ alg: "RS256", kid: "dev-key" })
      .setIssuer(issuer)
      .setAudience(opts.clientId)
      .setSubject(user.sub)
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);
    res.json({ access_token: randomBytes(16).toString("hex"), token_type: "Bearer", id_token: idToken, expires_in: 300 });
  });

  const server = await new Promise<import("node:http").Server>((resolve) => {
    const s = app.listen(opts.port ?? 0, "127.0.0.1", () => resolve(s));
  });
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { issuer, close: () => new Promise<void>((r) => server.close(() => r())) };
}

// `npm run mock-idp` starts it with the values from .env.example.
if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/").replace(/^\//, "")}`) {
  const idp = await startMockIdp({
    port: 4001,
    clientId: process.env.OIDC_CLIENT_ID ?? "local-dev-client",
    clientSecret: process.env.OIDC_CLIENT_SECRET ?? "local-dev-secret-change-me",
    redirectUri: process.env.OIDC_REDIRECT_URI ?? "http://localhost:5173/api/auth/sso/callback",
  });
  console.log(`mock OIDC provider at ${idp.issuer} (dev only)`);
}
