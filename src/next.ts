// foxlogin/next: the Fox Login session on the server side of a Next.js App Router application.
//
//   import { auth, requireAuth, withSession, foxLoginProxy, sessionRoute } from "foxlogin/next";
//
// The access token reaches the server in one of two ways (both are read, the header first):
//   1. `Authorization: Bearer <token>` on your own `fetch` calls (`await fox.getToken()`).
//   2. The httpOnly cookie `foxlogin_token`, which `<FoxLoginSessionSync>` from
//      `foxlogin/next/client` keeps up to date through the route handler of `sessionRoute()`.
//      Only the short-lived access token is in it, never the refresh token. Server Components
//      and Server Actions can only see the cookie.
// Tokens are checked with `verifyToken` (Web Crypto, no Node APIs), so `foxLoginProxy` also runs
// in `middleware.ts` on the Edge runtime. The secret key is never needed here.
import { FoxLoginError } from "./errors.js";
import { authenticate, errorBody, tokenOf, DEFAULT_COOKIE, bearerOf, cookieOf, type ServerAuthOptions } from "./server-auth.js";
import { verifyToken } from "./server.js";
import type { SessionClaims } from "./types.js";

export { FoxLoginError } from "./errors.js";
export { verifyToken, requireFreshAuth } from "./server.js";
export type { VerifyOptions, FreshnessOptions } from "./server.js";
export type { SessionClaims } from "./types.js";
export { DEFAULT_COOKIE, type ServerAuthOptions } from "./server-auth.js";

export interface FoxNextOptions extends ServerAuthOptions {
  /**
   * For a request authenticated by the cookie with a method other than GET, HEAD or OPTIONS:
   * refuse it unless its `Origin` (or `Sec-Fetch-Site`) shows it came from this site, against
   * cross-site request forgery. Default `true`. Server Actions have Next.js's own check.
   */
  checkOrigin?: boolean;
}

const SAFE = new Set(["GET", "HEAD", "OPTIONS"]);

/** `true` when a request comes from a page of the same host (or does not say). */
function sameOrigin(req: Request): boolean {
  const origin = req.headers.get("origin");
  if (origin) {
    const host = req.headers.get("x-forwarded-host")?.split(",")[0]?.trim() || req.headers.get("host") || new URL(req.url).host;
    try {
      return new URL(origin).host === host;
    } catch {
      return false;
    }
  }
  const site = req.headers.get("sec-fetch-site");
  return !site || site === "same-origin" || site === "none";
}

/** The access token of a request: `Authorization: Bearer` first, then the session cookie. */
export function getRequestToken(req: Request, opts: FoxNextOptions = {}): string | null {
  return tokenOf(req.headers.get("authorization"), req.headers.get("cookie"), opts)?.token ?? null;
}

/** Verifies a request's token and returns the claims, or the error to answer with. */
async function check(req: Request, opts: FoxNextOptions): Promise<{ claims: SessionClaims; error: null } | { claims: null; error: FoxLoginError }> {
  const t = tokenOf(req.headers.get("authorization"), req.headers.get("cookie"), opts);
  if (t?.from === "cookie" && opts.checkOrigin !== false && !SAFE.has(req.method.toUpperCase()) && !sameOrigin(req)) {
    return { claims: null, error: new FoxLoginError({ status: 403, code: "cross_site_request", message: "The request came from another site." }) };
  }
  return authenticate(t?.token ?? null, opts);
}

/**
 * The verified claims of a request (Route Handlers, `proxy.ts` / `middleware.ts`), or null when
 * it has no valid token. Never throws for a bad token.
 */
export async function getSession(req: Request, opts: FoxNextOptions = {}): Promise<SessionClaims | null> {
  return (await check(req, opts)).claims;
}

/**
 * The verified claims of the current request in a Server Component, Server Action or Route
 * Handler (read with `headers()` / `cookies()` from `next/headers`), or null.
 */
export async function auth(opts: ServerAuthOptions = {}): Promise<SessionClaims | null> {
  const { headers, cookies } = await import("next/headers");
  const h = bearerOf((await headers()).get("authorization"));
  const token = h ?? (opts.cookieName === false ? null : ((await cookies()).get(opts.cookieName ?? DEFAULT_COOKIE)?.value ?? null));
  return (await authenticate(token, opts)).claims;
}

/**
 * Like `auth()`, for pages and actions only a signed-in user may use: redirects to
 * `redirectTo` (with `redirect()` from `next/navigation`), or throws `FoxLoginError` 401.
 */
export async function requireAuth(opts: ServerAuthOptions & { redirectTo?: string } = {}): Promise<SessionClaims> {
  const claims = await auth(opts);
  if (claims) return claims;
  if (opts.redirectTo) {
    const { redirect } = await import("next/navigation");
    redirect(opts.redirectTo);
  }
  throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first." });
}

const json = (body: unknown, status: number, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...headers } });

/**
 * A Route Handler that answers 401 (`{error: {code, message}}`) without a valid token and
 * otherwise calls `handler` with the claims:
 *
 *   export const GET = withSession(async (req, { session }) => Response.json({ id: session.sub }));
 */
export function withSession<C = unknown>(
  handler: (req: Request, ctx: C & { session: SessionClaims }) => Response | Promise<Response>,
  opts: FoxNextOptions = {},
): (req: Request, ctx: C) => Promise<Response> {
  return async (req, ctx) => {
    const r = await check(req, opts);
    if (r.error) return json(errorBody(r.error), r.error.status);
    return handler(req, { ...(ctx as C), session: r.claims });
  };
}

export interface ProxyOptions extends FoxNextOptions {
  /**
   * Paths only signed-in users may open: path prefixes (`"/dashboard"` covers
   * `/dashboard/…`) or a function of the path. Default: every path the proxy runs on (narrow it
   * with `config.matcher`).
   */
  protect?: string[] | ((pathname: string) => boolean);
  /**
   * Where to send a signed-out page request, a path on this site (`"/sign-in"`); the page asked
   * for is added as `redirect_url`. Without it, and for `/api/…` paths, the answer is 401 JSON.
   */
  signInUrl?: string;
}

/**
 * Route protection for `proxy.ts` (Next.js 16) or `middleware.ts` (earlier versions; Edge
 * runtime works): resolves to a redirect or a 401 for a signed-out request to a protected path,
 * and to `undefined` (go on) otherwise.
 *
 *   export const proxy = foxLoginProxy({ protect: ["/dashboard"], signInUrl: "/sign-in" });
 *   export const config = { matcher: ["/((?!_next/|favicon.ico).*)"] };
 *
 * The page still loads its data with `auth()`; the proxy is the first gate, not the only one.
 */
export function foxLoginProxy(opts: ProxyOptions = {}): (req: Request) => Promise<Response | undefined> {
  const prefixes = Array.isArray(opts.protect) ? opts.protect.map((p) => p.replace(/\/+$/, "")) : null;
  const isProtected = (path: string): boolean => {
    if (typeof opts.protect === "function") return opts.protect(path);
    if (!prefixes) return true;
    return prefixes.some((p) => p === "" || path === p || path.startsWith(`${p}/`));
  };
  if (opts.signInUrl && !opts.signInUrl.startsWith("/")) throw new Error("foxLoginProxy: signInUrl must be a path on this site, e.g. /sign-in.");
  return async (req) => {
    const url = new URL(req.url);
    if (!isProtected(url.pathname)) return undefined;
    if (opts.signInUrl && url.pathname === opts.signInUrl.split("?")[0]) return undefined;
    const r = await check(req, opts);
    if (r.claims) return undefined;
    const api = url.pathname === "/api" || url.pathname.startsWith("/api/");
    if (!opts.signInUrl || api || r.error.status === 403) return json(errorBody(r.error), r.error.status);
    const to = new URL(opts.signInUrl, url);
    to.searchParams.set("redirect_url", url.pathname + url.search);
    return new Response(null, { status: 307, headers: { location: to.toString() } });
  };
}

export interface SessionRouteOptions extends ServerAuthOptions {
  /** The cookie's `Secure` flag. Default `true`, except when `NODE_ENV` is `development` (http://localhost). */
  secure?: boolean;
  /** Default `lax`. */
  sameSite?: "lax" | "strict";
  /** Default `/`. */
  path?: string;
  /** Set it to share the cookie with subdomains; default: this host only. */
  domain?: string;
}

function isDev(): boolean {
  return (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.NODE_ENV === "development";
}

/** The `Set-Cookie` value for the session cookie (`token` null clears it). */
export function sessionCookie(token: string | null, maxAge: number, opts: SessionRouteOptions = {}): string {
  const name = opts.cookieName === false ? DEFAULT_COOKIE : (opts.cookieName ?? DEFAULT_COOKIE);
  const parts = [`${name}=${token ?? ""}`, `Path=${opts.path ?? "/"}`, `Max-Age=${token ? Math.max(0, Math.floor(maxAge)) : 0}`, "HttpOnly", `SameSite=${opts.sameSite === "strict" ? "Strict" : "Lax"}`];
  if (opts.secure ?? !isDev()) parts.push("Secure");
  if (opts.domain) parts.push(`Domain=${opts.domain}`);
  return parts.join("; ");
}

/**
 * The Route Handler that keeps the session cookie in step with the client
 * (`app/api/foxlogin/session/route.ts`):
 *
 *   export const { POST, DELETE } = sessionRoute({ applicationId: "app_…" });
 *
 * `POST` with `Authorization: Bearer <access token>` verifies the token and sets it as an
 * httpOnly cookie that expires with the token; `DELETE` clears it. Both answer
 * `{ signedIn, changed }` (`changed`: the server now sees another user or none, so server
 * components should render again). Set `applicationId` so tokens of other applications are refused.
 */
export function sessionRoute(opts: SessionRouteOptions = {}): { POST: (req: Request) => Promise<Response>; DELETE: (req: Request) => Promise<Response> } {
  const name = opts.cookieName === false ? DEFAULT_COOKIE : (opts.cookieName ?? DEFAULT_COOKIE);
  const previous = async (req: Request): Promise<SessionClaims | null> => {
    const old = cookieOf(req.headers.get("cookie"), name);
    return old ? verifyToken(old, opts).catch(() => null) : null;
  };
  return {
    async POST(req) {
      // Only from the header: a cookie or a form field could be sent by another site.
      const token = bearerOf(req.headers.get("authorization"));
      const r = await authenticate(token, opts);
      if (r.error) return json(errorBody(r.error), r.error.status, { "set-cookie": sessionCookie(null, 0, opts) });
      const before = await previous(req);
      const changed = !before || before.sub !== r.claims.sub || before.sid !== r.claims.sid;
      return json({ signedIn: true, changed }, 200, { "set-cookie": sessionCookie(token, r.claims.exp - Math.floor(Date.now() / 1000), opts) });
    },
    async DELETE(req) {
      const had = cookieOf(req.headers.get("cookie"), name) !== null;
      return json({ signedIn: false, changed: had }, 200, { "set-cookie": sessionCookie(null, 0, opts) });
    },
  };
}
