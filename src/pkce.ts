// PKCE (RFC 7636, S256) for magic links and the hosted pages.
const b64url = (b: Uint8Array): string => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/**
 * A PKCE pair for the hosted sign-in pages: keep `codeVerifier`, send `codeChallenge`
 * (base64url of its SHA-256, method S256).
 */
export async function createPkce(): Promise<{ codeVerifier: string; codeChallenge: string }> {
  const raw = new Uint8Array(32);
  globalThis.crypto.getRandomValues(raw);
  const codeVerifier = b64url(raw);
  return { codeVerifier, codeChallenge: await s256(codeVerifier) };
}

/** base64url (no padding) of the SHA-256 of a PKCE verifier. */
export async function s256(verifier: string): Promise<string> {
  return b64url(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

