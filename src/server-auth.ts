// Internal: reading and verifying the access token of an incoming request, shared by the server
// adapters (foxlogin/next, /express, /hono, /fastify). Web APIs only, so it runs on Edge runtimes.
import { FoxLoginError } from "./errors.js";
import { verifyToken, type VerifyOptions } from "./server.js";
import type { SessionClaims } from "./types.js";

/** The cookie the adapters read the access token from by default. */
export const DEFAULT_COOKIE = "foxlogin_token";

/** Options of the server adapters: `verifyToken`'s options and where the token is read. */
export interface ServerAuthOptions extends VerifyOptions {
  /**
   * The cookie to read the access token from when the request has no `Authorization: Bearer`
   * header. Default `foxlogin_token`; `false` reads the header only.
   */
  cookieName?: string | false;
}

/** The token of `Authorization: Bearer <token>`, or null. @internal */
export function bearerOf(header: string | null | undefined): string | null {
  const m = /^Bearer[ \t]+([A-Za-z0-9._~+/-]+=*)[ \t]*$/i.exec(header ?? "");
  return m?.[1] ?? null;
}

/** The value of one cookie of a `Cookie` header, or null. @internal */
export function cookieOf(header: string | null | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0 || part.slice(0, i).trim() !== name) continue;
    const v = part.slice(i + 1).trim().replace(/^"(.*)"$/, "$1");
    try {
      return decodeURIComponent(v) || null;
    } catch {
      return null;
    }
  }
  return null;
}

/** The access token of a request: the `Authorization` header first, then the cookie. @internal */
export function tokenOf(authorization: string | null | undefined, cookie: string | null | undefined, opts: ServerAuthOptions): { token: string; from: "header" | "cookie" } | null {
  const h = bearerOf(authorization);
  if (h) return { token: h, from: "header" };
  if (opts.cookieName === false) return null;
  const c = cookieOf(cookie, opts.cookieName ?? DEFAULT_COOKIE);
  return c ? { token: c, from: "cookie" } : null;
}

/** @internal */
export function signedOut(): FoxLoginError {
  return new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first." });
}

/** The verified claims, or the error to answer with (401 for a missing or bad token). @internal */
export async function authenticate(token: string | null, opts: ServerAuthOptions): Promise<{ claims: SessionClaims; error: null } | { claims: null; error: FoxLoginError }> {
  if (!token) return { claims: null, error: signedOut() };
  try {
    return { claims: await verifyToken(token, opts), error: null };
  } catch (e) {
    const error = e instanceof FoxLoginError ? e : new FoxLoginError({ status: 401, code: "invalid_token", message: "Invalid token." });
    return { claims: null, error };
  }
}

/** The JSON body of an error answer, in the shape of Fox Login's own errors. @internal */
export function errorBody(e: FoxLoginError): { error: { code: string; message: string } } {
  return { error: { code: e.code, message: e.message } };
}
