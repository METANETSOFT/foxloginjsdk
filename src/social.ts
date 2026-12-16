// Sign-in with Google, Microsoft, GitHub and Apple, the return page and account linking.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { normalizePhone } from "./validate.js";
import { randomState, STATE_KEY, VERIFIER_KEY } from "./util.js";
import { createPkce } from "./pkce.js";
import type { Session, SignInResult, MfaRequired, SocialProvider, LinkRequired, RedirectResult } from "./types.js";

/**
 * The URL that starts Google sign-in. `redirectUri` must be one of the application's
 * redirect URLs. Fox Login picks the Google app itself (its own, or the application's own
 * when set up in the dashboard), so this URL is the same in both modes.
 *
 * PKCE (fox-operations#3966): `codeChallenge` (from `createPkce`, S256) is required. The
 * server refuses `/oauth/google/start` without it; `signInWithGoogle` generates and keeps
 * the pair itself, so only call this directly when you manage the verifier yourself.
 */
export function googleSignInUrl(fox: FoxLoginFrontend, input: { redirectUri: string; state: string; codeChallenge: string; country?: string }): string {
  const q = new URLSearchParams({
    publishable_key: fox.key,
    redirect_uri: input.redirectUri,
    state: input.state,
    code_challenge: input.codeChallenge,
    code_challenge_method: "S256",
  });
  if (input.country) q.set("country", input.country);
  return fox.urlNow("oauth.google.start", {}, q);
}

/**
 * Browser: sends the user to Google. A random `state` and a fresh PKCE pair (`createPkce`)
 * are kept in sessionStorage: `handleRedirect` checks `state` and sends `codeVerifier` at
 * exchange time.
 */
export async function signInWithGoogle(fox: FoxLoginFrontend, input: { redirectUri: string; country?: string }): Promise<void> {
  return signInWithProvider(fox, { ...input, provider: "google" });
}

/**
 * The URL that starts sign-in with Google, Microsoft, GitHub or Apple. The provider must be
 * on for the application; `redirectUri` must be one of its redirect URLs. The browser comes
 * back the same way for every provider: handle it with `handleRedirect`.
 *
 * PKCE (fox-operations#3966): `codeChallenge` (from `createPkce`, S256) is required. The
 * server refuses `/oauth/{provider}/start` without it, since otherwise the `fox_code` this
 * flow ends with could be redeemed by anyone who merely saw the redirect URL (a login-CSRF:
 * an attacker completes their own sign-in and sends the victim the resulting `fox_code`
 * redirect, who ends up signed into the attacker's account). `signInWithProvider` generates
 * and keeps the pair itself; only call this directly when you manage the verifier yourself.
 */
export function oauthSignInUrl(fox: FoxLoginFrontend, input: { provider: SocialProvider; redirectUri: string; state: string; codeChallenge: string; country?: string }): string {
  const q = new URLSearchParams({
    publishable_key: fox.key,
    redirect_uri: input.redirectUri,
    state: input.state,
    code_challenge: input.codeChallenge,
    code_challenge_method: "S256",
  });
  if (input.country) q.set("country", input.country);
  return fox.urlNow("oauth.start", { provider: input.provider }, q);
}

/**
 * Browser: sends the user to the provider. A random `state` and a fresh PKCE pair
 * (`createPkce`) are kept in sessionStorage: `handleRedirect` checks `state` when the
 * browser comes back to `redirectUri`, and sends `codeVerifier` at exchange time so the
 * resulting `fox_code` can only be redeemed by the same browser that started the flow.
 */
export async function signInWithProvider(fox: FoxLoginFrontend, input: { provider: SocialProvider; redirectUri: string; country?: string }): Promise<void> {
  const state = randomState();
  const { codeVerifier, codeChallenge } = await createPkce();
  try {
    globalThis.sessionStorage?.setItem(STATE_KEY, state);
    globalThis.sessionStorage?.setItem(VERIFIER_KEY, codeVerifier);
  } catch {
    /* storage blocked: handleRedirect's state/verifier check is skipped; the server
     * still enforces code_challenge/code_verifier, it just can't be satisfied here. */
  }
  globalThis.location.assign(oauthSignInUrl(fox, { ...input, state, codeChallenge }));
}

/**
 * `link_required`, way 1, step 1: emails a six-digit code to the address of the existing
 * account (never to one you send). `region` is the one that came with the ticket.
 */
export async function sendLinkCode(fox: FoxLoginFrontend, input: { ticket: string; region?: string | null }): Promise<{ status: "code_sent" }> {
  return fox.post("client.oauth.link.start", { ticket: input.ticket }, input.region ? await fox.hostOf(input.region) : await fox.entryHost());
}

/**
 * Finishes `link_required`: links the provider account to the existing account and signs
 * in. The proof that the account is the person's own is `code` (from `sendLinkCode`), or,
 * without a code, the session this client is signed in with (`signed_out` when there is
 * none; `not_this_account` when it belongs to another user). A wrong code (`invalid_code`)
 * leaves the ticket usable.
 */
export async function linkAccount(fox: FoxLoginFrontend, input: { ticket: string; region?: string | null; code?: string }): Promise<SignInResult> {
  const host = input.region ? await fox.hostOf(input.region) : await fox.entryHost();
  if (input.code !== undefined) return fox.completeSignIn("client.oauth.link", { ticket: input.ticket, code: input.code }, host);
  const token = await fox.getToken();
  if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in to the existing account first, or send the code from the email.", retryable: false });
  const r = await fox.send<Session | MfaRequired>("client.oauth.link", { host, headers: { authorization: `Bearer ${token}` }, body: { ticket: input.ticket } });
  return fox.finishSignIn(r, host);
}

/**
 * Call on the page a social sign-in (Google, Microsoft, GitHub, Apple) returns to (with its
 * URL, by default `location.href`). Magic-link returns are handled by `handleMagicLinkRedirect`
 * from `foxlogin/frontend/magic-link` (or `FoxLogin.handleRedirect`, which does both).
 * Resolves to `null` when the URL is not a Fox Login return; otherwise signs in
 * (`signed_in` / `mfa_required` / `mfa_setup_required`), or, for a new user, asks first:
 * `country_required` (the country) or `profile_required` (the application's required fields
 * in `fields`, plus the country when `country` is null). Then call `completeGoogleSignUp`.
 * `link_required`: the address belongs to an existing account; finish with `linkAccount`.
 * Throws `FoxLoginError` with the code from `fox_error` when the sign-in did not finish.
 */
export async function handleRedirect(fox: FoxLoginFrontend, url: string = globalThis.location?.href ?? ""): Promise<RedirectResult | null> {
  const u = new URL(url);
  const q = u.searchParams;
  if (!q.has("fox_code") && !q.has("fox_status") && !q.has("fox_error")) return null;
  let expected: string | null = null;
  let verifier: string | null = null;
  try {
    expected = globalThis.sessionStorage?.getItem(STATE_KEY) ?? null;
    verifier = globalThis.sessionStorage?.getItem(VERIFIER_KEY) ?? null;
    globalThis.sessionStorage?.removeItem(STATE_KEY);
    globalThis.sessionStorage?.removeItem(VERIFIER_KEY);
  } catch {
    expected = null;
    verifier = null;
  }
  if (expected && q.get("state") !== expected) {
    throw new FoxLoginError({ status: 400, code: "invalid_state", message: "The sign-in did not start in this browser. Start again.", retryable: false });
  }
  const err = q.get("fox_error");
  if (err) throw new FoxLoginError({ status: 400, code: err, message: `The sign-in did not finish (${err}).`, retryable: err !== "access_denied" && err !== "email_not_verified" });
  if (q.get("fox_status") === "country_required") return { status: "country_required", ticket: q.get("fox_ticket") ?? "" };
  if (q.get("fox_status") === "profile_required") {
    return { status: "profile_required", ticket: q.get("fox_ticket") ?? "", fields: (q.get("fox_fields") ?? "").split(",").filter(Boolean), country: q.get("fox_country") };
  }
  if (q.get("fox_status") === "link_required") return { status: "link_required", ticket: q.get("fox_ticket") ?? "", region: q.get("fox_region") };
  // The code was issued by the user's region (`fox_region`), which may not be the entry one.
  // code_verifier (fox-operations#3966): proves this browser is the one that started the
  // flow and received the matching code_challenge; without it the server refuses the code.
  const region = q.get("fox_region");
  return fox.completeSignIn("client.oauth.token", { code: q.get("fox_code"), code_verifier: verifier }, region ? await fox.hostOf(region) : undefined);
}

/**
 * New Google user: creates the account and signs in. `country` is needed unless the redirect
 * carried one; `profile` holds the required fields from `profile_required` (and optional
 * ones). Field errors (`missing_field`, `invalid_field`, `field_taken`) can be fixed and sent
 * again with the same ticket. `link_required` when the address belongs to an existing
 * account after all.
 */
export async function completeGoogleSignUp(fox: FoxLoginFrontend, input: { ticket: string; country?: string; profile?: Record<string, unknown> }): Promise<SignInResult | LinkRequired> {
  const phone = input.profile?.phone;
  if (typeof phone === "string" && phone.trim() && !normalizePhone(phone)) {
    throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905321234567.", details: { field: "phone" } });
  }
  const r = await fox.post<Session | MfaRequired | { status: "link_required"; ticket: string; region?: string | null }>("client.oauth.complete", input);
  if ("status" in r && r.status === "link_required") return { status: "link_required", ticket: r.ticket, region: r.region ?? null };
  return fox.finishSignIn(r as Session | MfaRequired, await fox.entryHost());
}
