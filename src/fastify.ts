// foxlogin/fastify: a Fastify (4 and 5) plugin and preHandler that verify the Fox Login access token.
//
//   import { foxLogin } from "foxlogin/fastify";
//   await app.register(foxLogin, { applicationId: "app_…" });
//   app.get("/api/me", { preHandler: app.foxAuth }, async (req) => ({ id: req.foxUser!.sub }));
//
// The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie.
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { authenticate, errorBody, tokenOf, type ServerAuthOptions } from "./server-auth.js";
import type { SessionClaims } from "./types.js";

export { FoxLoginError } from "./errors.js";
export { verifyToken, requireFreshAuth } from "./server.js";
export type { SessionClaims } from "./types.js";
export { DEFAULT_COOKIE, type ServerAuthOptions } from "./server-auth.js";

/** A preHandler hook: answers 401 without a valid token, else sets `request.foxUser`. */
export type FoxPreHandler = (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>;

declare module "fastify" {
  interface FastifyRequest {
    /** The verified claims of the Fox Login access token; null until a Fox Login preHandler set them. */
    foxUser: SessionClaims | null;
  }
  interface FastifyInstance {
    /** The preHandler of the `foxLogin` plugin (its options). */
    foxAuth: FoxPreHandler;
    /** Like `foxAuth`, but goes on without a valid token (`request.foxUser` null). */
    foxOptionalAuth: FoxPreHandler;
  }
}

const one = (v: string | string[] | undefined): string | undefined => (Array.isArray(v) ? v[0] : v);

function preHandler(opts: ServerAuthOptions, optional: boolean): FoxPreHandler {
  return async (request, reply) => {
    const t = tokenOf(one(request.headers.authorization), one(request.headers.cookie), opts);
    const r = await authenticate(t?.token ?? null, opts);
    request.foxUser = r.claims;
    if (r.error && !optional) return reply.code(r.error.status).send(errorBody(r.error));
    return undefined;
  };
}

/** The preHandler without the plugin (then `request.foxUser` is not declared up front). */
export function requireAuth(opts: ServerAuthOptions = {}): FoxPreHandler {
  return preHandler(opts, false);
}

/** Sets `request.foxUser` to the claims, or null without a valid token, and always goes on. */
export function optionalAuth(opts: ServerAuthOptions = {}): FoxPreHandler {
  return preHandler(opts, true);
}

/**
 * The plugin: declares `request.foxUser` and adds `fastify.foxAuth` and
 * `fastify.foxOptionalAuth`, available in the scope it is registered in and its parent (like
 * `fastify-plugin`). To protect every route: `app.addHook("preHandler", app.foxAuth)`.
 */
export function foxLogin(fastify: FastifyInstance, opts: ServerAuthOptions, done: (err?: Error) => void): void {
  fastify.decorateRequest("foxUser", null);
  fastify.decorate("foxAuth", preHandler(opts, false));
  fastify.decorate("foxOptionalAuth", preHandler(opts, true));
  done();
}
(foxLogin as unknown as Record<symbol, unknown>)[Symbol.for("skip-override")] = true;
(foxLogin as unknown as Record<symbol, unknown>)[Symbol.for("fastify.display-name")] = "foxlogin";
