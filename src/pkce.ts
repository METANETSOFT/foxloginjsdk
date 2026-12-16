// PKCE (RFC 7636, S256) for magic links and the hosted pages; the nonce of native sign-in.
import type { NativeNonce } from "./types.js";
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

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** SHA-256 of `value` in lowercase hex: what the provider must put in the ID token. */
export async function sha256Hex(value: string): Promise<string> {
  return hex(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))));
}

/**
 * The nonce of one native sign-in. Give `hashed` to the provider (Google Identity Services'
 * `nonce`, Sign in with Apple JS's `nonce`), so it ends up in the ID token; send `raw` to
 * `signInWithIdToken`. Fox Login checks that the token carries the SHA-256 of `raw`. Make a
 * new one for every sign-in; each works once.
 */
export async function createNativeNonce(): Promise<NativeNonce> {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  const raw = b64url(bytes);
  return { raw, hashed: await sha256Hex(raw) };
}

