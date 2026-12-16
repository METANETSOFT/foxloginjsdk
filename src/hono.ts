// foxlogin/hono: Hono middleware that verifies the Fox Login access token. Web APIs only: runs on
// Cloudflare Workers, Deno, Bun, Vercel Edge and Node.
//
//   import { requireAuth } from "foxlogin/hono";
//   app.use("/api/*", requireAuth());
//   app.get("/api/me", (c) => c.json({ id: c.var.foxUser.sub }));
//
// On Workers, where there is no process.env, give the deployment from the bindings:
//   app.use("/api/*", requireAuth((c) => ({ discoveryUrl: c.env.FOXLOGIN_BASE_URL })));
import type { Context, MiddlewareHandler } from "hono";
import { authenticate, errorBody, tokenOf, type ServerAuthOptions } from "./server-auth.js";
import type { SessionClaims } from "./types.js";

export { FoxLoginError } from "./errors.js";
export { verifyToken, requireFreshAuth } from "./server.js";
export type { SessionClaims } from "./types.js";
export { DEFAULT_COOKIE, type ServerAuthOptions } from "./server-auth.js";

/** The variables `requireAuth` sets: `c.var.foxUser`. */
export type FoxAuthEnv = { Variables: { foxUser: SessionClaims } };
/** The variables `optionalAuth` sets: `c.var.foxUser`, null when signed out. */
export type FoxOptionalAuthEnv = { Variables: { foxUser: SessionClaims | null } };

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Opts = ServerAuthOptions | ((c: Context<any>) => ServerAuthOptions);

function middleware(opts: Opts, optional: boolean): MiddlewareHandler {
  return async (c, next) => {
    const o = typeof opts === "function" ? opts(c) : opts;
    const t = tokenOf(c.req.header("authorization"), c.req.header("cookie"), o);
    const r = await authenticate(t?.token ?? null, o);
    if (r.error && !optional) return c.json(errorBody(r.error), r.error.status as 401);
    c.set("foxUser" as never, r.claims as never);
    await next();
  };
}

/** Answers 401 (`{error: {code, message}}`) without a valid token; else sets `c.var.foxUser`. */
export function requireAuth(opts: Opts = {}): MiddlewareHandler<FoxAuthEnv> {
  return middleware(opts, false) as MiddlewareHandler<FoxAuthEnv>;
}

/** Sets `c.var.foxUser` to the claims, or to null without a valid token, and always goes on. */
export function optionalAuth(opts: Opts = {}): MiddlewareHandler<FoxOptionalAuthEnv> {
  return middleware(opts, true) as MiddlewareHandler<FoxOptionalAuthEnv>;
}
