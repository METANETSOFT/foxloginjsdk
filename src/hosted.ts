// The hosted pages Fox Login serves for the application: sign-in, sign-up, reset, sign-out.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { fillPath, operationOf } from "./discovery.js";
import { createPkce } from "./pkce.js";
import { randomState } from "./util.js";
import type { SignInResult } from "./types.js";
import type { HostedPage } from "./client.js";

const HOSTED_KEY = "foxlogin:hosted";

/**
 * The URL of a hosted page (the sign-in pages Fox Login serves for the application).
 * `state` is a random value you keep and compare on return; `codeChallenge` comes from
 * `createPkce()`. `redirectUri` must be one of the application's redirect URLs.
 */
export function hostedSignInUrl(fox: FoxLoginFrontend, input: { redirectUri: string; state: string; codeChallenge: string; locale?: "en" | "tr" | "de"; page?: HostedPage }): string {
  const q = new URLSearchParams({ publishable_key: fox.key, redirect_uri: input.redirectUri, state: input.state, code_challenge: input.codeChallenge, code_challenge_method: "S256" });
  if (input.locale) q.set("locale", input.locale);
  return fox.urlNow(`hosted.${(input.page ?? "sign-in").replace(/-/g, "_")}`, {}, q);
}

/**
 * Browser: sends the user to the hosted sign-in (or sign-up) page. The state and the PKCE
 * verifier are kept in sessionStorage for `handleHostedRedirect`.
 */
export async function signInWithHostedPage(fox: FoxLoginFrontend, input: { redirectUri: string; locale?: "en" | "tr" | "de"; page?: HostedPage }): Promise<void> {
  const state = randomState();
  const { codeVerifier, codeChallenge } = await createPkce();
  const store = globalThis.sessionStorage;
  if (!store) throw new FoxLoginError({ status: 0, code: "storage_unavailable", message: "sessionStorage is needed to keep the sign-in state. Use hostedSignInUrl and exchangeHostedCode instead.", retryable: false });
  store.setItem(HOSTED_KEY, JSON.stringify({ state, codeVerifier, redirectUri: input.redirectUri }));
  globalThis.location.assign(hostedSignInUrl(fox, { ...input, state, codeChallenge }));
}

/**
 * Call on the page a hosted page returns to. Resolves to `null` when the URL carries no
 * `code`; otherwise compares `state` with the one kept by `signInWithHostedPage` (a mismatch
 * or a missing one throws `invalid_state` and nothing is sent) and exchanges the code.
 */
export async function handleHostedRedirect(fox: FoxLoginFrontend, url: string = globalThis.location?.href ?? ""): Promise<SignInResult | null> {
  const q = new URL(url).searchParams;
  const code = q.get("code");
  if (!code) return null;
  let kept: { state?: string; codeVerifier?: string; redirectUri?: string } | null = null;
  try {
    kept = JSON.parse(globalThis.sessionStorage?.getItem(HOSTED_KEY) ?? "null");
    globalThis.sessionStorage?.removeItem(HOSTED_KEY);
  } catch {
    kept = null;
  }
  if (!kept?.state || !kept.codeVerifier || !kept.redirectUri || q.get("state") !== kept.state) {
    throw new FoxLoginError({ status: 400, code: "invalid_state", message: "The sign-in did not start in this browser. Start again.", retryable: false });
  }
  return exchangeHostedCode(fox, { code, codeVerifier: kept.codeVerifier, redirectUri: kept.redirectUri, region: q.get("fox_region") });
}

/**
 * Exchanges the one-time `code` of a hosted page for the session, at the host of the
 * `fox_region` that came with it. Compare `state` yourself first. A refusal is
 * `invalid_grant` (`details.reason`); send the user to the hosted page again.
 */
export async function exchangeHostedCode(fox: FoxLoginFrontend, input: { code: string; codeVerifier: string; redirectUri: string; region?: string | null }): Promise<SignInResult> {
  const host = input.region ? await fox.hostOf(input.region) : await fox.entryHost();
  return fox.completeSignIn("client.hosted.token", { code: input.code, code_verifier: input.codeVerifier, redirect_uri: input.redirectUri }, host);
}

/**
 * The URL of the hosted sign-out page for the current session (on the host of the user's
 * region). The browser comes back to `redirectUri` with `fox_status=signed_out` or
 * `cancelled`; call `signOut()` there to forget the session locally. Null when signed out.
 */
export async function hostedSignOutUrl(fox: FoxLoginFrontend, input: { redirectUri: string; state?: string; locale?: "en" | "tr" | "de" }): Promise<string | null> {
  await fox.loaded;
  const s = fox.session;
  if (!s?.session_id) return null;
  const q = new URLSearchParams({ publishable_key: fox.key, redirect_uri: input.redirectUri, session_id: s.session_id });
  if (input.state) q.set("state", input.state);
  if (input.locale) q.set("locale", input.locale);
  return `${await fox.sessionHost()}${fillPath(operationOf(await fox.discovery.get(), "hosted.sign_out"))}?${q}`;
}
