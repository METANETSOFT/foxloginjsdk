// Magic links: a sign-in link by email, the return page, and the code for another device.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { createPkce, s256 } from "./pkce.js";
import type { SignInResult, MagicLinkResult } from "./types.js";

/** A magic link lives 15 minutes; its verifier is kept that long after the last request. */
const MAGIC_LIFE_MS = 15 * 60_000;

type WebStore = { getItem(k: string): string | null; setItem(k: string, v: string): void; removeItem(k: string): void };

/**
 * Where a page keeps the magic-link verifier: `localStorage`, which the tab the email opens
 * shares with the tab that asked; `sessionStorage` where there is no page. Null outside a
 * browser (the instance keeps it then) and when storage is blocked.
 */
function webStore(): WebStore | null {
  const g = globalThis as { document?: unknown; localStorage?: WebStore; sessionStorage?: WebStore };
  try {
    if (g.document && g.localStorage) return g.localStorage;
    return g.sessionStorage ?? null;
  } catch {
    return null;
  }
}

/** The verifier of the magic links this browser asked for; null when none is live. */
function readMagic(fox: FoxLoginFrontend): string | null {
  const store = webStore();
  let raw: string | null = fox.magic;
  try {
    if (store) raw = store.getItem(`${fox.storageKey}:magic`);
  } catch {
    raw = fox.magic;
  }
  if (!raw) return null;
  try {
    const kept = JSON.parse(raw) as { v?: unknown; at?: unknown };
    if (typeof kept.v === "string" && typeof kept.at === "number" && Date.now() - kept.at < MAGIC_LIFE_MS) return kept.v;
  } catch {
    /* not ours: treated as none */
  }
  return null;
}

function writeMagic(fox: FoxLoginFrontend, verifier: string | null): void {
  const raw = verifier === null ? null : JSON.stringify({ v: verifier, at: Date.now() });
  fox.magic = raw;
  try {
    const store = webStore();
    if (raw === null) store?.removeItem(`${fox.storageKey}:magic`);
    else store?.setItem(`${fox.storageKey}:magic`, raw);
  } catch {
    /* storage blocked: the instance keeps it */
  }
}

/**
 * Emails a sign-in link to `redirectUri` (one of the application's redirect URLs) with
 * `fox_magic` and `fox_region` added. Always resolves to `{status: "link_sent"}`. The link
 * works once, for 15 minutes, and only in the browser that asked: the SDK makes a PKCE
 * verifier (S256), keeps it (`localStorage` on a page, so the tab the email opens finds it)
 * and sends its challenge. `handleRedirect` on that page signs in. Asking again keeps the
 * verifier, so an earlier link still works. The email also carries a six-digit code for
 * `signInWithMagicLinkCode`.
 *
 * `codeChallenge`: for an application that keeps the verifier itself (see `createPkce`);
 * the SDK then stores nothing and the verifier is passed to the sign-in call.
 */
export async function sendMagicLink(fox: FoxLoginFrontend, input: { email: string; redirectUri: string; codeChallenge?: string }): Promise<{ status: "link_sent" }> {
  const host = await fox.hostForEmail(input.email);
  let challenge = input.codeChallenge;
  if (!challenge) {
    const verifier = readMagic(fox) ?? (await createPkce()).codeVerifier;
    writeMagic(fox, verifier);
    challenge = await s256(verifier);
  }
  return fox.post("client.sign_in.magic_link", { email: input.email, redirect_uri: input.redirectUri, code_challenge: challenge }, host);
}

/**
 * Signs in with the `fox_magic` token of a magic link, at the region `fox_region` names,
 * with the verifier `sendMagicLink` kept (or `codeVerifier`). In a browser that did not ask
 * for the link it resolves to `{status: "link_other_browser"}`: nobody is signed in and the
 * link stays usable.
 */
export async function signInWithMagicLink(fox: FoxLoginFrontend, input: { token: string; region?: string | null; codeVerifier?: string }): Promise<MagicLinkResult> {
  const verifier = input.codeVerifier ?? readMagic(fox);
  const host = input.region ? await fox.hostOf(input.region) : await fox.entryHost();
  let r: SignInResult;
  try {
    r = await fox.completeSignIn("client.sign_in.magic_link.verify", { token: input.token, ...(verifier ? { code_verifier: verifier } : {}) }, host);
  } catch (e) {
    if (e instanceof FoxLoginError && e.code === "link_other_browser") return { status: "link_other_browser" };
    throw e;
  }
  if (!input.codeVerifier) writeMagic(fox, null);
  return r;
}

/**
 * Magic link opened on another device: the six-digit code from the same email, typed into
 * the browser that asked, signs that browser in. Throws `magic_link_not_started` (nothing is
 * sent) when this browser has no live verifier, `invalid_code` for a wrong code and
 * `too_many_wrong_codes` (wait `retryAfter` seconds; the link itself keeps working).
 */
export async function signInWithMagicLinkCode(fox: FoxLoginFrontend, input: { email: string; code: string; codeVerifier?: string }): Promise<SignInResult> {
  const verifier = input.codeVerifier ?? readMagic(fox);
  if (!verifier) {
    throw new FoxLoginError({ status: 0, code: "magic_link_not_started", message: "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.", retryable: false });
  }
  const r = await fox.completeSignIn("client.sign_in.magic_link.code", { email: input.email, code: input.code, code_verifier: verifier }, await fox.hostForEmail(input.email));
  if (!input.codeVerifier) writeMagic(fox, null);
  return r;
}

/**
 * Call on the page a magic link returns to (with its URL, by default `location.href`).
 * Resolves to `null` when the URL carries no `fox_magic`; otherwise signs in like
 * `signInWithMagicLink` (also `link_other_browser`). A link may be opened in another browser
 * than the one that asked for it, so no state is checked.
 */
export async function handleMagicLinkRedirect(fox: FoxLoginFrontend, url: string = globalThis.location?.href ?? ""): Promise<MagicLinkResult | null> {
  const q = new URL(url).searchParams;
  const magic = q.get("fox_magic");
  return magic ? signInWithMagicLink(fox, { token: magic, region: q.get("fox_region") }) : null;
}
