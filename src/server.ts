import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import { FoxLoginError, request } from "./errors.js";
import type { SessionClaims, User } from "./types.js";

export { FoxLoginError } from "./errors.js";
export type { SessionClaims, User, Region } from "./types.js";

export const ISSUER = "https://api.foxlogin.app";
const DEFAULT_JWKS = `${ISSUER}/.well-known/jwks.json`;

const jwksCache = new Map<string, JWTVerifyGetKey>();

export interface VerifyOptions {
  /** Default https://api.foxlogin.app/.well-known/jwks.json */
  jwksUrl?: string;
  /** Reject tokens of other applications. */
  applicationId?: string;
  /** Inject a key set (tests, offline). */
  keys?: JWTVerifyGetKey;
}

/**
 * Verifies a session token on your backend without calling Fox Login for every request.
 * EdDSA (Ed25519) only; checks issuer, expiry (60 s leeway) and optionally the application.
 */
export async function verifyToken(token: string, opts: VerifyOptions = {}): Promise<SessionClaims> {
  const url = opts.jwksUrl ?? DEFAULT_JWKS;
  let keys = opts.keys ?? jwksCache.get(url);
  if (!keys) {
    keys = createRemoteJWKSet(new URL(url), { cacheMaxAge: 60 * 60 * 1000, cooldownDuration: 30_000 });
    jwksCache.set(url, keys);
  }
  try {
    const { payload } = await jwtVerify(token, keys, { algorithms: ["EdDSA", "Ed25519"], issuer: ISSUER, clockTolerance: 60 });
    const claims = payload as unknown as SessionClaims;
    if (opts.applicationId && claims.app !== opts.applicationId) {
      throw new FoxLoginError({ status: 401, code: "wrong_application", message: "The token belongs to another application." });
    }
    return claims;
  } catch (e) {
    if (e instanceof FoxLoginError) throw e;
    throw new FoxLoginError({ status: 401, code: "invalid_token", message: e instanceof Error ? e.message : "Invalid token." });
  }
}

export interface Application {
  id: string;
  name: string;
  region: string;
  multi_region: boolean;
  block: string;
  sector: string | null;
  user_countries: string[];
  country_restriction: { mode: "all" | "only_listed"; countries: string[] };
  publishable_key: string;
  created_at: string;
}

export interface AdminOptions {
  /**
   * A secret key (`sk_live_…`) for one application, or an organization API key (`fk_live_…`)
   * for all applications. Creating applications needs an organization key. Keep it on the server.
   */
  apiKey?: string;
  /** Same as `apiKey`; reads well with `process.env.FOXLOGIN_SECRET_KEY`. Wins when both are set. */
  secretKey?: string;
  baseUrl?: string;
  fetch?: typeof fetch;
}

/**
 * Management API client for your backend. Pass a secret key (`sk_live_…`) for one application,
 * or an organization API key (`fk_live_…`) for all applications.
 */
export class FoxLoginAdmin {
  private readonly base: string;
  private readonly key: string;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: AdminOptions) {
    const key = opts.secretKey ?? opts.apiKey;
    if (!key || !(key.startsWith("sk_") || key.startsWith("fk_"))) {
      throw new FoxLoginError({
        status: 0,
        code: "invalid_api_key",
        message: "Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
      });
    }
    this.key = key;
    this.base = (opts.baseUrl ?? `${ISSUER}`).replace(/\/$/, "");
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  private call<T>(method: string, path: string, body?: unknown): Promise<T> {
    return request<T>(this.fetchImpl, `${this.base}/v1${path}`, { method, headers: { authorization: `Bearer ${this.key}` }, body });
  }

  readonly applications = {
    create: (input: {
      name: string;
      region: "EU" | "TR";
      sector?: string;
      userCountries?: string[];
      countryRestriction?: { mode: "all" | "only_listed"; countries: string[] };
    }) =>
      this.call<Application>("POST", "/applications", {
        name: input.name,
        region: input.region,
        sector: input.sector,
        user_countries: input.userCountries ?? [],
        country_restriction: input.countryRestriction,
      }),
    list: () => this.call<{ data: Application[] }>("GET", "/applications"),
    get: (appId: string) => this.call<Application>("GET", `/applications/${encodeURIComponent(appId)}`),
  };

  readonly users = {
    create: (
      appId: string,
      input: { email: string; country: string; name?: string; labels?: Record<string, string>; password?: string; emailVerified?: boolean },
    ) =>
      this.call<User>("POST", `/applications/${encodeURIComponent(appId)}/users`, {
        email: input.email,
        country: input.country,
        name: input.name,
        labels: input.labels ?? {},
        password: input.password,
        email_verified: input.emailVerified ?? false,
      }),
    get: (appId: string, userId: string) =>
      this.call<User>("GET", `/applications/${encodeURIComponent(appId)}/users/${encodeURIComponent(userId)}`),
  };
}
