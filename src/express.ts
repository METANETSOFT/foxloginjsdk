// foxlogin/express: Express (4 and 5) middleware that verifies the Fox Login access token.
//
//   import { requireAuth } from "foxlogin/express";
//   app.get("/api/me", requireAuth(), (req, res) => res.json({ id: req.foxUser!.sub }));
//
// The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie.
import { authenticate, errorBody, tokenOf, type ServerAuthOptions } from "./server-auth.js";
import type { SessionClaims } from "./types.js";

export { FoxLoginError } from "./errors.js";
export { verifyToken, requireFreshAuth } from "./server.js";
export type { SessionClaims } from "./types.js";
export { DEFAULT_COOKIE, type ServerAuthOptions } from "./server-auth.js";

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** The verified claims of the Fox Login access token (set by `requireAuth` / `optionalAuth`). */
      foxUser?: SessionClaims | null;
    }
  }
}

/** The parts of Express's request and response these middlewares use. */
export interface AuthRequest {
  headers: Record<string, string | string[] | undefined>;
  foxUser?: SessionClaims | null;
}
export interface AuthResponse {
  status(code: number): { json(body: unknown): unknown };
}
export type Middleware = (req: AuthRequest, res: AuthResponse, next: (err?: unknown) => void) => void;

const one = (v: string | string[] | undefined): string | undefined => (Array.isArray(v) ? v[0] : v);

function middleware(opts: ServerAuthOptions, optional: boolean): Middleware {
  return (req, res, next) => {
    const t = tokenOf(one(req.headers.authorization), one(req.headers.cookie), opts);
    authenticate(t?.token ?? null, opts).then((r) => {
      req.foxUser = r.claims;
      if (r.error && !optional) {
        res.status(r.error.status).json(errorBody(r.error));
        return;
      }
      next();
    }, next);
  };
}

/** Answers 401 (`{error: {code, message}}`) without a valid token; else sets `req.foxUser` and goes on. */
export function requireAuth(opts: ServerAuthOptions = {}): Middleware {
  return middleware(opts, false);
}

/** Sets `req.foxUser` to the claims, or to null without a valid token, and always goes on. */
export function optionalAuth(opts: ServerAuthOptions = {}): Middleware {
  return middleware(opts, true);
}
