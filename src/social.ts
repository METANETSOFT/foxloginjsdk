// Sign-in with Google, Microsoft, GitHub and Apple, the return page and account linking.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { normalizePhone } from "./validate.js";
import { randomState, STATE_KEY, VERIFIER_KEY } from "./util.js";
import { createPkce } from "./pkce.js";
import type { Session, SignInResult, MfaRequired, SocialProvider, LinkRequired, EmailCodeRequired, RedirectResult, NativeProvider, SocialAccount, SocialLinkStart } from "./types.js";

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
 * `email_code_required`: the provider did not verify the address; finish with
 * `startSocialEmailCode` and `finishSocialEmailCode`. `social_link_ready`: the return of
 * `startSocialLink`; finish with `finishSocialLink`.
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
  if (q.get("fox_status") === "email_code_required") return { status: "email_code_required", ticket: q.get("fox_ticket") ?? "", region: q.get("fox_region") };
  if (q.get("fox_status") === "social_link_ready") return { status: "social_link_ready", ticket: q.get("fox_ticket") ?? "", region: q.get("fox_region") };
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

/**
 * Signs in with an ID token the app already has, without a redirect: Google's account sheet
 * on Android (Credential Manager) or Google One Tap / the Sign in with Google button on the
 * web, Sign in with Apple on Apple devices (in React Native or Capacitor apps, for example).
 * Request the token with `nonce.hashed` from `createNativeNonce`, then pass `nonce.raw` here.
 *
 * `country` creates a new user at once (else `{status: "country_required", ticket}`: ask for
 * the country, then `completeGoogleSignUp`); `profile` holds the application's user fields
 * for a new user; `name` is the name Apple gave the app (the first time only).
 * `link_required`: the address belongs to an existing account; finish with `linkAccount`.
 * `email_code_required`: the provider did not verify the address; finish with
 * `startSocialEmailCode` and `finishSocialEmailCode`.
 * The application must list the client IDs (Google) or bundle IDs (Apple) in the dashboard,
 * else `provider_not_configured`. A token that is not for this application, has expired or
 * carries another nonce throws `invalid_id_token`; a nonce used before throws `nonce_used`.
 */
export async function signInWithIdToken(
  fox: FoxLoginFrontend,
  input: { provider: NativeProvider; idToken: string; nonce: string; country?: string; profile?: Record<string, unknown>; name?: string },
): Promise<SignInResult | LinkRequired | EmailCodeRequired | { status: "country_required"; ticket: string }> {
  if (input.provider !== "google" && input.provider !== "apple") {
    throw new FoxLoginError({ status: 0, code: "invalid_provider", message: "Native sign-in takes google or apple.", details: { field: "provider" } });
  }
  const phone = input.profile?.phone;
  if (typeof phone === "string" && phone.trim() && !normalizePhone(phone)) {
    throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905321234567.", details: { field: "phone" } });
  }
  const name = input.name?.trim();
  const body: Record<string, unknown> = { provider: input.provider, id_token: input.idToken, nonce: input.nonce };
  if (input.country) body.country = input.country;
  if (input.profile) body.profile = input.profile;
  if (name) body.name = name;
  const host = await fox.entryHost();
  const r = await fox.post<Session | MfaRequired | { status: "country_required" | "link_required" | "email_code_required"; ticket: string; region?: string | null }>("client.oauth.native", body, host);
  if ("status" in r && r.status === "link_required") return { status: "link_required", ticket: r.ticket, region: r.region ?? null };
  if ("status" in r && r.status === "email_code_required") return { status: "email_code_required", ticket: r.ticket, region: r.region ?? null };
  if ("status" in r && r.status === "country_required") return { status: "country_required", ticket: r.ticket };
  return fox.finishSignIn(r as Session | MfaRequired, host);
}

/**
 * `email_code_required`, step 1: emails a six-digit code to the address the provider gave
 * (masked in `email`). The code is good for 10 minutes and 5 tries; at most 3 codes per ticket
 * (`rate_limited`). `region` is the one that came with the ticket. A wrong or expired ticket
 * throws `invalid_code`.
 */
export async function startSocialEmailCode(fox: FoxLoginFrontend, input: { ticket: string; region?: string | null }): Promise<{ status: "code_sent"; email: string }> {
  return fox.post("client.oauth.email_code.start", { ticket: input.ticket }, input.region ? await fox.hostOf(input.region) : await fox.entryHost());
}

/**
 * Finishes `email_code_required` with the code from `startSocialEmailCode`: the address counts
 * as verified and the sign-in goes on as with a verified one. An existing account with that
 * address is linked at once (the code already proves the mailbox) and signed in. A new user
 * needs a country: send `country`, or finish `{status: "country_required", ticket}` with
 * `completeGoogleSignUp`. `link_required`: the account lives in another region; finish with
 * `linkAccount`. A wrong code throws `invalid_code` (each try counts).
 */
export async function finishSocialEmailCode(
  fox: FoxLoginFrontend,
  input: { ticket: string; code: string; country?: string; region?: string | null },
): Promise<SignInResult | LinkRequired | { status: "country_required"; ticket: string }> {
  const host = input.region ? await fox.hostOf(input.region) : await fox.entryHost();
  const body: Record<string, unknown> = { ticket: input.ticket, code: input.code };
  if (input.country) body.country = input.country;
  const r = await fox.post<Session | MfaRequired | { status: "country_required" | "link_required"; ticket: string; region?: string | null }>("client.oauth.email_code", body, host);
  if ("status" in r && r.status === "link_required") return { status: "link_required", ticket: r.ticket, region: r.region ?? null };
  if ("status" in r && r.status === "country_required") return { status: "country_required", ticket: r.ticket };
  return fox.finishSignIn(r as Session | MfaRequired, host);
}

/** The social accounts linked to the signed-in user. */
export async function listSocialAccounts(fox: FoxLoginFrontend): Promise<SocialAccount[]> {
  return (await fox.authed<{ data: SocialAccount[] }>("client.social_accounts.list")).data;
}

/**
 * Starts linking a social account to the signed-in user: send the browser (same tab or popup)
 * to `url`. It comes back to `redirectUri` (one of the application's redirect URLs) with
 * `social_link_ready` from `handleRedirect`; finish with `finishSocialLink`. A random `state`
 * is made when none is given and kept in sessionStorage for `handleRedirect` to check. Needs
 * fresh proof (`reauthentication_required`: call `stepUp`, then repeat).
 */
export async function startSocialLink(fox: FoxLoginFrontend, input: { provider: SocialProvider; redirectUri: string; state?: string }): Promise<SocialLinkStart> {
  const state = input.state ?? randomState();
  const r = await fox.authed<{ url: string; expires_in: number }>("client.social_accounts.start", { redirect_uri: input.redirectUri, state }, { provider: input.provider });
  try {
    globalThis.sessionStorage?.setItem(STATE_KEY, state);
    globalThis.sessionStorage?.removeItem(VERIFIER_KEY);
  } catch {
    /* storage blocked: handleRedirect's state check is skipped. */
  }
  return { url: r.url, expiresIn: r.expires_in };
}

/**
 * Finishes `social_link_ready` with the signed-in user's session (the same user who started).
 * Resolves to the linked account. Throws `social_account_in_use` when that provider account
 * belongs to another user, `not_this_account` for a session of another user and
 * `reauthentication_required` without fresh proof.
 */
export async function finishSocialLink(fox: FoxLoginFrontend, input: { ticket: string; region?: string | null }): Promise<SocialAccount> {
  if (!input.region) return fox.authed<SocialAccount>("client.social_accounts.finish", { ticket: input.ticket });
  const token = await fox.getToken();
  if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
  return fox.send<SocialAccount>("client.social_accounts.finish", { host: await fox.hostOf(input.region), headers: { authorization: `Bearer ${token}` }, body: { ticket: input.ticket } });
}

/**
 * Links a Google or Apple account to the signed-in user with an ID token the app already has
 * (requested with `nonce.hashed` from `createNativeNonce`; pass `nonce.raw` here). Throws
 * `invalid_id_token`, `nonce_used` or `social_account_in_use`.
 */
export async function linkSocialNative(fox: FoxLoginFrontend, input: { provider: NativeProvider; idToken: string; nonce: string }): Promise<SocialAccount> {
  if (input.provider !== "google" && input.provider !== "apple") {
    throw new FoxLoginError({ status: 0, code: "invalid_provider", message: "Native linking takes google or apple.", details: { field: "provider" } });
  }
  return fox.authed<SocialAccount>("client.social_accounts.native", { provider: input.provider, id_token: input.idToken, nonce: input.nonce });
}

/**
 * Unlinks the signed-in user's account of `provider`. Throws `not_found` when none is linked
 * and `last_sign_in_method` when it is the account's only way to sign in.
 */
export function unlinkSocialAccount(fox: FoxLoginFrontend, input: { provider: SocialProvider | (string & {}) }): Promise<void> {
  return fox.authed<void>("client.social_accounts.delete", undefined, { provider: input.provider });
}
