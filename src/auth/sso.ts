import { createHash, randomBytes } from "node:crypto";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import { z } from "zod";

/**
 * Minimal OpenID Connect client: Authorization Code flow with PKCE (S256),
 * `state` against login CSRF and `nonce` against ID-token replay. Works with
 * any compliant IdP (Microsoft Entra ID, Google, Okta, Auth0, Keycloak...).
 */
export interface SsoSettings {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

const discoverySchema = z.object({
  issuer: z.string(),
  authorization_endpoint: z.url(),
  token_endpoint: z.url(),
  jwks_uri: z.url(),
});
type Discovery = z.infer<typeof discoverySchema>;

const b64url = (buf: Buffer) => buf.toString("base64url");

export function pkcePair() {
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  return { verifier, challenge };
}

export function createSsoClient(settings: SsoSettings, fetchImpl: typeof fetch = fetch) {
  let discovery: Promise<Discovery> | null = null;
  let jwks: ReturnType<typeof createRemoteJWKSet> | null = null;

  async function discover(): Promise<Discovery> {
    discovery ??= (async () => {
      const url = new URL(".well-known/openid-configuration", settings.issuer.replace(/\/?$/, "/"));
      const res = await fetchImpl(url, { signal: AbortSignal.timeout(5000) });
      if (!res.ok) throw new Error(`OIDC discovery failed: ${res.status}`);
      const doc = discoverySchema.parse(await res.json());
      if (doc.issuer !== settings.issuer) throw new Error("OIDC issuer mismatch");
      return doc;
    })().catch((err) => {
      discovery = null; // retry on the next login instead of caching the failure
      throw err;
    });
    return discovery;
  }

  return {
    /** Builds the IdP redirect plus the one-time values the caller must store in short-lived cookies. */
    async start() {
      const d = await discover();
      const state = b64url(randomBytes(24));
      const nonce = b64url(randomBytes(24));
      const { verifier, challenge } = pkcePair();
      const url = new URL(d.authorization_endpoint);
      url.search = new URLSearchParams({
        response_type: "code",
        client_id: settings.clientId,
        redirect_uri: settings.redirectUri,
        scope: "openid email profile",
        state,
        nonce,
        code_challenge: challenge,
        code_challenge_method: "S256",
      }).toString();
      return { url: url.toString(), state, nonce, verifier };
    },

    /** Exchanges the code and verifies the ID token's signature, issuer, audience, expiry and nonce. */
    async finish(code: string, verifier: string, nonce: string): Promise<JWTPayload & { sub: string }> {
      const d = await discover();
      const res = await fetchImpl(d.token_endpoint, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          authorization: `Basic ${Buffer.from(
            `${encodeURIComponent(settings.clientId)}:${encodeURIComponent(settings.clientSecret)}`,
          ).toString("base64")}`,
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: settings.redirectUri,
          code_verifier: verifier,
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) throw new Error(`OIDC token exchange failed: ${res.status}`);
      const { id_token } = z.object({ id_token: z.string() }).parse(await res.json());

      jwks ??= createRemoteJWKSet(new URL(d.jwks_uri));
      const { payload } = await jwtVerify(id_token, jwks, {
        issuer: d.issuer,
        audience: settings.clientId,
        algorithms: ["RS256", "ES256"],
        clockTolerance: 30,
      });
      if (payload.nonce !== nonce) throw new Error("OIDC nonce mismatch");
      if (!payload.sub) throw new Error("OIDC token has no subject");
      return payload as JWTPayload & { sub: string };
    },
  };
}

export type SsoClient = ReturnType<typeof createSsoClient>;
