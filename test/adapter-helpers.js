// Shared helpers for the framework adapter tests.
import { generateKeyPair, exportJWK, SignJWT } from "jose";

export const user = { id: "usr_eu_1", region: "EU", email: "a@b.com", email_verified: true, name: null, country: "DE", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };

const json = (b, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });

/** A fetch for the client: sign-in works, everything else (discovery included) is 404 or empty. */
export function clientFetch() {
  return async (u) => {
    const p = new URL(String(u)).pathname;
    if (p === "/v1/client/sign_in") return json({ user, session_id: "ses_1", access_token: "at1", refresh_token: "rt1", token_type: "Bearer", expires_in: 600 });
    if (p === "/v1/client/sign_out") return new Response(null, { status: 204 });
    return json({ error: { code: "not_found", message: "x" } }, 404);
  };
}

export const clientOptions = () => ({ publishableKey: "pk_live_eu_test", regionHosts: { EU: "https://eu.auth.foxlogin.app" }, fetch: clientFetch() });

/** An Ed25519 key set and a function that signs access tokens with it. */
export async function tokens() {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "eu-v1", alg: "EdDSA", use: "sig" };
  const sign = (claims = {}, ttl = 600) => {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ rgn: "EU", app: "app_1", sid: "ses_1", labels: {}, ...claims })
      .setProtectedHeader({ alg: "EdDSA", kid: "eu-v1" })
      .setIssuer("https://api.foxlogin.app")
      .setIssuedAt(now)
      .setExpirationTime(now + ttl)
      .setSubject(claims.sub ?? "usr_eu_1")
      .sign(privateKey);
  };
  return { jwks: { keys: [jwk] }, sign };
}

export const tick = () => new Promise((r) => setTimeout(r, 0));
