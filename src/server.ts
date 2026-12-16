import { importJWK, jwtVerify, type JWTVerifyGetKey } from "jose";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { DEFAULT_DISCOVERY_BASE, DEFAULT_JWKS_URI, Discovery, envBaseUrl, HostPolicy, fillPath, operationOf, type DiscoveryDocument, type RequestOptions } from "./discovery.js";
import { FoxLoginError, request } from "./errors.js";
import type { Identifier, IdentifierKind, Labels, Passkey, Provider, SessionClaims, SocialProvider, User, UserInvitation } from "./types.js";

export { FoxLoginError, ErrorCodes } from "./errors.js";
export type { ErrorCode } from "./errors.js";
export type { SessionClaims, User, Region, Passkey, Provider, SocialProvider, UserInvitation, Labels, Identifier, IdentifierKind } from "./types.js";
export type { DiscoveryDocument, DiscoveryOperation, DiscoveryRegion, RequestOptions, ServerKind } from "./discovery.js";

/** The built-in issuer; the discovery document's `issuer` is used when it can be read. */
export const ISSUER = "https://api.foxlogin.app";
const DEFAULT_JWKS = DEFAULT_JWKS_URI;
const JWKS_TTL_MS = 60 * 60 * 1000;
const JWKS_COOLDOWN_MS = 30_000;
const LEEWAY_S = 60;
/** ML-DSA-44 sizes (FIPS 204): public key and signature, in bytes. */
const ML_DSA_44_PUB = 1312;
const ML_DSA_44_SIG = 2420;

/** The signature algorithms `verifyToken` accepts. */
export type TokenAlg = "EdDSA" | "ML-DSA-44";

/**
 * A public key of the Fox Login key set: Ed25519 (`kty: "OKP"`, `crv`, `x`) or ML-DSA-44
 * (`kty: "AKP"`, `pub`; RFC 9964).
 */
export interface FoxJwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  crv?: string;
  x?: string;
  pub?: string;
  [k: string]: unknown;
}

const jwksCache = new Map<string, { keys: FoxJwk[]; fetchedAt: number }>();

export interface VerifyOptions {
  /**
   * One key set to use instead of the discovery document's `jwks_uris` (default: every key set
   * the document lists, one per region; built-in https://api.foxlogin.app/.well-known/jwks.json).
   */
  jwksUrl?: string;
  /**
   * The `iss` tokens must carry. Default: the discovery document's `issuer`; with `jwksUrl`,
   * `jwks` or `keys` (keys pinned by you, no document is read) https://api.foxlogin.app.
   */
  issuer?: string;
  /** Where to read the discovery document. Default: `FOXLOGIN_BASE_URL`, else https://api.foxlogin.app. Its host is trusted. */
  discoveryUrl?: string;
  /** Extra hosts the discovery document may name (see the README, "Hosts and paths"). */
  allowedHosts?: string[];
  /**
   * Reject tokens of other applications, by comparing `aud` (falling back to `app` for
   * tokens signed before `aud` existed). Required by default (fox-operations#3960): every
   * application in a region signs with the same key, so a token's signature alone does not
   * say which application issued it — omitting this would accept any application's token,
   * including one a free account minted on its own application with a spoofed
   * `labels`/`email`/`email_verified`. Set `multiApp: true` instead, for a backend that
   * deliberately serves more than one of your own applications and checks `claims.app`/
   * `claims.aud` itself right after verifying.
   */
  applicationId?: string;
  /**
   * Explicit opt-out of the `applicationId` requirement, for a backend that serves more than
   * one of your own applications and checks `claims.app`/`claims.aud` itself. Verification
   * still runs and returns claims; it is the caller's responsibility to compare the audience.
   */
  multiApp?: boolean;
  /** Inject a key set as JSON (tests, offline). Works for EdDSA and ML-DSA-44 keys. */
  jwks?: { keys: FoxJwk[] };
  /** Inject a jose key resolver (tests, offline). EdDSA tokens only; prefer `jwks`. */
  keys?: JWTVerifyGetKey;
  /** For fetching the key set. Default: the global `fetch`. */
  fetch?: typeof fetch;
}

function invalid(message: string): FoxLoginError {
  return new FoxLoginError({ status: 401, code: "invalid_token", message });
}

function b64urlBytes(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw invalid("The token is not base64url.");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function jsonPart(s: string, what: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(b64urlBytes(s)));
  } catch {
    throw invalid(`The token ${what} is not JSON.`);
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw invalid(`The token ${what} is not a JSON object.`);
  return v as Record<string, unknown>;
}

/** One discovery client per `fetch` and address, shared by every `verifyToken` and admin client. */
const discoveries = new WeakMap<object, Map<string, Discovery>>();

/** The shared discovery client for these options (server side: `If-None-Match`, memory only). */
export function serverDiscovery(opts: { discoveryUrl?: string; baseUrl?: string; allowedHosts?: string[]; fetch?: typeof fetch }): Discovery {
  const raw = opts.fetch ?? globalThis.fetch;
  // Explicit options win; then FOXLOGIN_BASE_URL; then the built-in host.
  const env = opts.discoveryUrl || opts.baseUrl ? undefined : envBaseUrl();
  const url = opts.discoveryUrl ?? opts.baseUrl ?? env ?? DEFAULT_DISCOVERY_BASE;
  const key = `${url}|${(opts.baseUrl ?? "")}|${(opts.allowedHosts ?? []).join(",")}`;
  let byKey = discoveries.get(raw);
  if (!byKey) discoveries.set(raw, (byKey = new Map()));
  let d = byKey.get(key);
  if (!d) {
    d = new Discovery({ url, fetch: (opts.fetch ?? globalThis.fetch.bind(globalThis)) as typeof fetch, policy: new HostPolicy([opts.discoveryUrl, opts.baseUrl, env], opts.allowedHosts), browser: false });
    byKey.set(key, d);
  }
  return d;
}

async function fetchJwks(url: string, fetchImpl: typeof fetch): Promise<FoxJwk[]> {
  let body: unknown;
  try {
    const res = await fetchImpl(url, { headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    body = await res.json();
  } catch (e) {
    throw invalid(`Could not load the Fox Login public keys: ${e instanceof Error ? e.message : String(e)}`);
  }
  const keys = (body as { keys?: unknown })?.keys;
  if (!Array.isArray(keys)) throw invalid("The Fox Login key set has no keys.");
  const list = keys.filter((k): k is FoxJwk => Boolean(k) && typeof k === "object");
  jwksCache.set(url, { keys: list, fetchedAt: Date.now() });
  return list;
}

/** The key sets to look in and the issuer to require, from the options or the discovery document. */
async function trustOf(opts: VerifyOptions): Promise<{ urls: string[]; issuer: string; discovery: Discovery | null }> {
  if (opts.jwks || opts.keys || opts.jwksUrl) return { urls: [opts.jwksUrl ?? DEFAULT_JWKS], issuer: opts.issuer ?? ISSUER, discovery: null };
  const discovery = serverDiscovery(opts);
  const doc = await discovery.get();
  return { urls: doc.jwks_uris.length ? doc.jwks_uris : [DEFAULT_JWKS], issuer: opts.issuer ?? doc.issuer, discovery };
}

/** Every key of these key sets: cached ones, fetched when missing or older than an hour. A key set that cannot be read is skipped. */
async function keysOf(urls: string[], fetchImpl: typeof fetch, force: boolean): Promise<{ keys: FoxJwk[]; errors: string[] }> {
  const errors: string[] = [];
  const lists = await Promise.all(
    urls.map(async (url) => {
      const cached = jwksCache.get(url);
      const old = !cached || Date.now() - cached.fetchedAt > JWKS_TTL_MS || (force && Date.now() - cached.fetchedAt > JWKS_COOLDOWN_MS);
      if (!old) return cached.keys;
      try {
        return await fetchJwks(url, fetchImpl);
      } catch (e) {
        errors.push(e instanceof Error ? e.message : String(e));
        return cached?.keys ?? [];
      }
    }),
  );
  return { keys: lists.flat(), errors };
}

/**
 * The key the token names: from the cached key sets, and when the `kid` is new, once more
 * after refreshing the discovery document (a region added later) and its key sets.
 */
async function findKey(kid: string, opts: VerifyOptions, trust: { urls: string[]; issuer: string; discovery: Discovery | null }): Promise<FoxJwk> {
  if (opts.jwks) {
    const k = opts.jwks.keys.find((j) => j.kid === kid);
    if (!k) throw invalid("The token names a key that is not in the key set.");
    return k;
  }
  const fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  let { keys, errors } = await keysOf(trust.urls, fetchImpl, false);
  let k = keys.find((j) => j.kid === kid);
  if (!k) {
    let urls = trust.urls;
    if (trust.discovery) {
      await trust.discovery.refreshIfOlder(JWKS_COOLDOWN_MS);
      const doc = trust.discovery.current();
      urls = doc.jwks_uris.length ? doc.jwks_uris : urls;
      trust.issuer = opts.issuer ?? doc.issuer;
    }
    ({ keys, errors } = await keysOf(urls, fetchImpl, true));
    k = keys.find((j) => j.kid === kid);
  }
  if (!k && errors.length && !keys.length) throw invalid(errors[0] ?? "Could not load the Fox Login public keys.");
  if (!k) throw invalid("The token names a key that Fox Login does not publish.");
  return k;
}

/** The algorithm a published key verifies, after checking the key has that algorithm's shape. */
function algOfKey(k: FoxJwk): TokenAlg {
  if (k.use !== undefined && k.use !== "sig") throw invalid("The key is not a signing key.");
  if (k.kty === "OKP" && k.crv === "Ed25519" && typeof k.x === "string" && (k.alg === undefined || k.alg === "EdDSA" || k.alg === "Ed25519")) return "EdDSA";
  if (k.kty === "AKP" && k.alg === "ML-DSA-44" && typeof k.pub === "string") return "ML-DSA-44";
  throw invalid("The key's type and algorithm are not supported.");
}

/** exp (60 s leeway), nbf, iss and sub, exactly as for EdDSA tokens. */
function checkClaims(p: Record<string, unknown>, issuer: string): void {
  const now = Math.floor(Date.now() / 1000);
  if (p.iss !== issuer) throw invalid("The token was not issued by Fox Login.");
  if (typeof p.exp !== "number" || p.exp + LEEWAY_S < now) throw invalid("The token has expired.");
  if (p.nbf !== undefined && (typeof p.nbf !== "number" || p.nbf - LEEWAY_S > now)) throw invalid("The token is not valid yet.");
  if (typeof p.sub !== "string" || !p.sub) throw invalid("The token has no subject.");
}

/**
 * Verifies a session token on your backend without calling Fox Login for every request.
 *
 * The key is chosen by the token's `kid` from the Fox Login key set (cached for an hour,
 * fetched again once for an unknown `kid`), and the token is refused unless its `alg` is the
 * algorithm that key was published with: EdDSA (Ed25519), or ML-DSA-44 (FIPS 204, RFC 9964)
 * for applications whose `token_alg` says so. A token cannot choose its own algorithm;
 * `none`, HS256, RS256 and everything else is refused. Then issuer, expiry (60 s leeway) and
 * optionally the application are checked. A restricted token of a sign-in that still has
 * requirements (a non-empty `req` claim) is refused with `403 requirements_pending`.
 */
export async function verifyToken(token: string, opts: VerifyOptions = {}): Promise<SessionClaims> {
  try {
    if (typeof token !== "string") throw invalid("The token is not a string.");
    const parts = token.split(".");
    if (parts.length !== 3) throw invalid("The token is not a signed JWT.");
    const [h, p, sig] = parts as [string, string, string];
    const header = jsonPart(h, "header");
    const alg = header.alg;
    if (alg !== "EdDSA" && alg !== "Ed25519" && alg !== "ML-DSA-44") throw invalid("The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).");
    if (header.crit !== undefined || header.b64 !== undefined) throw invalid("The token uses an extension that is not supported.");

    const trust = await trustOf(opts);
    let payload: Record<string, unknown>;
    if (opts.keys && !opts.jwks) {
      // A jose resolver was injected: jose picks the key. It cannot be asked for AKP keys here.
      if (alg === "ML-DSA-44") throw invalid("ML-DSA-44 tokens need the `jwks` option (or the default key set), not `keys`.");
      payload = (await jwtVerify(token, opts.keys, { algorithms: ["EdDSA", "Ed25519"], issuer: trust.issuer, clockTolerance: LEEWAY_S })).payload;
    } else {
      if (typeof header.kid !== "string" || !header.kid) throw invalid("The token names no key (kid).");
      const jwk = await findKey(header.kid, opts, trust);
      const keyAlg = algOfKey(jwk);
      if ((alg === "Ed25519" ? "EdDSA" : alg) !== keyAlg) throw invalid("The token's algorithm is not the algorithm of its key.");
      if (keyAlg === "EdDSA") {
        const key = await importJWK({ kty: "OKP", crv: "Ed25519", x: jwk.x as string }, "EdDSA");
        payload = (await jwtVerify(token, key, { algorithms: ["EdDSA", "Ed25519"], issuer: trust.issuer, clockTolerance: LEEWAY_S })).payload;
      } else {
        const pub = b64urlBytes(jwk.pub as string);
        const signature = b64urlBytes(sig);
        if (pub.length !== ML_DSA_44_PUB) throw invalid("The ML-DSA-44 key has the wrong length.");
        if (signature.length !== ML_DSA_44_SIG) throw invalid("The signature has the wrong length.");
        // RFC 9964: pure ML-DSA, empty context, over `base64url(header).base64url(payload)`.
        if (!ml_dsa44.verify(signature, new TextEncoder().encode(`${h}.${p}`), pub)) throw invalid("The signature does not verify.");
        payload = jsonPart(p, "payload");
      }
    }
    checkClaims(payload, trust.issuer);
    const claims = payload as unknown as SessionClaims;
    // A restricted (requirements) token never counts as signed in.
    if (Array.isArray(claims.req) ? claims.req.length > 0 : claims.req !== undefined && claims.req !== null) {
      const req = Array.isArray(claims.req) ? claims.req.filter((x): x is string => typeof x === "string") : [];
      throw new FoxLoginError({ status: 403, code: "requirements_pending", message: "This sign-in still has requirements to meet; the token only works for meeting them.", details: { requirements: req } });
    }
    // fox-operations#3960: every application in a region signs with the same key, so a good
    // signature alone does not say which application issued the token. Checking the audience
    // is required by default — a caller must explicitly opt into skipping it (`multiApp`) for
    // a backend that deliberately serves more than one of its own applications.
    if (!opts.applicationId && !opts.multiApp) {
      throw new FoxLoginError({ status: 401, code: "missing_application_id", message: "Pass applicationId (or multiApp: true if this backend deliberately serves more than one of your applications)." });
    }
    if (opts.applicationId && (claims.aud ?? claims.app) !== opts.applicationId) {
      throw new FoxLoginError({ status: 401, code: "wrong_application", message: "The token belongs to another application." });
    }
    return claims;
  } catch (e) {
    if (e instanceof FoxLoginError) throw e;
    throw invalid(e instanceof Error ? e.message : "Invalid token.");
  }
}

/** How recently and how strongly the user authenticated, for a check before a sensitive action. */
export interface FreshnessOptions {
  /** The user must have authenticated (sign-in or `stepUp`) within this many seconds. */
  maxAge?: number;
  /** A second factor must have been passed in this session. */
  mfa?: boolean;
  /** With `mfa`: the second factor must have been passed within this many seconds. */
  mfaMaxAge?: number;
}

/**
 * Throws `FoxLoginError` (status 403, code `step_up_required`) unless the verified claims
 * show a recent enough authentication. Ask the user to confirm with `fox.stepUp(…)` in the
 * client and retry with the fresh token. Tokens without `auth_time` never pass `maxAge`.
 */
export function requireFreshAuth(claims: SessionClaims, opts: FreshnessOptions): void {
  const now = Math.floor(Date.now() / 1000);
  const need = (factor: "password" | "mfa", message: string) =>
    new FoxLoginError({ status: 403, code: "step_up_required", message, details: { factor } });
  if (opts.maxAge !== undefined && !(typeof claims.auth_time === "number" && now - claims.auth_time <= opts.maxAge)) {
    throw need("password", "Confirm it is you to continue.");
  }
  if (opts.mfa || opts.mfaMaxAge !== undefined) {
    if (claims.mfa !== true) throw need("mfa", "This action needs two-factor authentication.");
    if (opts.mfaMaxAge !== undefined && !(typeof claims.mfa_time === "number" && now - claims.mfa_time <= opts.mfaMaxAge)) {
      throw need("mfa", "Confirm your two-factor code to continue.");
    }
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
  /** Signature algorithm of the application's session tokens. */
  token_alg?: TokenAlg;
  token?: { email_claims?: boolean };
  sign_in?: { password?: boolean; email_code?: boolean; magic_link?: boolean; username?: boolean };
  password_reset?: { method: "code" | "link"; redirect_url?: string | null };
  sign_up?: { mode: "public" | "invitation_only" };
  passkeys?: { enabled: boolean; rp_id?: string; origins?: string[] };
  hosted?: { display_name: string | null; logo_url: string | null; brand_color: string | null; theme: "light" | "dark" | "auto" };
  redirect_urls?: string[];
}

/**
 * Input of `applications.update`, under the API's names. Send only what changes: a key left
 * out keeps the stored value. Objects marked "merged" keep the keys you leave out.
 */
export interface ApplicationUpdate {
  name?: string;
  /** Shown on the application's card; `""` removes it. */
  description?: string;
  /** Must equal the application's entry region (`422 region_immutable`). */
  region?: string;
  sector?: string | null;
  token_alg?: TokenAlg;
  /** Replaces the stored user fields; a `custom` list left out keeps the custom fields. */
  user_fields?: { fields?: Record<string, unknown>; custom?: Record<string, unknown>[] };
  /** More than one value per identifier kind. Merged. */
  identifiers?: { multi_email?: boolean; multi_phone?: boolean; multi_username?: boolean; default_calling_code?: string | null; recovery_optional?: boolean };
  /** Merged: send only the keys you change. `username` since contract 0.11. */
  sign_in?: {
    password?: boolean;
    email_code?: boolean;
    magic_link?: boolean;
    username?: boolean;
    merge_same_email?: boolean;
    email_delivery?: string;
    sms?: boolean;
    sms_delivery?: string;
  };
  /** Rules for new passwords. Merged. */
  password?: { min_length?: number; require_digit?: boolean; require_mixed_case?: boolean; require_symbol?: boolean; leaked_check?: boolean };
  /** The automatic lock of password sign-in after wrong passwords. Merged. */
  lockout?: { enabled?: boolean; max_attempts?: number; window_minutes?: number; lock_minutes?: number };
  /** How long sessions last; `idle_timeout_minutes: null` turns the idle timeout off. Merged. */
  session?: { lifetime_minutes?: number; idle_timeout_minutes?: number | null };
  /** Refuse addresses of disposable e-mail services (`400 disposable_email`). */
  block_disposable_email?: boolean;
  password_reset?: { method?: "code" | "link"; redirect_url?: string | null };
  /** Where a finished sign-in lands; `null` or `""` clears one. */
  sign_in_redirects?: { default?: string | null; providers?: Record<string, string | null> };
  sign_up?: { mode?: "public" | "invitation_only" };
  /** Merged. */
  mfa?: { policy?: "off" | "optional" | "required"; recovery_codes?: boolean; sms?: boolean; email?: boolean };
  /** Replaces the whole list (at most 20). */
  redirect_urls?: string[];
  /**
   * Browser origins that may use the publishable key (at most 20), checked like
   * `PUT …/allowed-origins`. Replaces the list; `[]` allows every origin.
   */
  allowed_origins?: string[];
  /** SMS protection: countries, limits, "Call me". Merged. */
  sms?: Record<string, unknown>;
  /** Look of the hosted sign-in pages. Merged. */
  hosted?: {
    display_name?: string | null;
    logo_url?: string | null;
    brand_color?: string | null;
    theme?: "light" | "dark" | "auto";
    terms_url?: string | null;
    privacy_url?: string | null;
    support_url?: string | null;
  };
  country_restriction?: {
    mode: "all" | "only_listed";
    countries: string[];
    ip_check?: { enabled?: boolean; sign_up?: boolean; sign_in?: boolean };
  };
  providers?: { google?: { enabled?: boolean; mode?: string; client_id?: string; client_secret?: string } };
  /** CAPTCHA / bot protection. Merged. */
  captcha?: Record<string, unknown>;
  /** Passkeys (`enabled`, `rp_id`, `origins`, `hosted_pages`, `android_apps`, `apple_apps`). Merged. */
  passkeys?: { enabled?: boolean; rp_id?: string; origins?: string[]; hosted_pages?: boolean; android_apps?: unknown[]; apple_apps?: unknown[] };
  [key: string]: unknown;
}

/** Input of `invitations.create`. */
export interface InvitationInput {
  email: string;
  /** ISO 3166-1 alpha-2. Decides the region that stores the invitation and the account. */
  country: string;
  name?: string;
  profile?: Record<string, unknown>;
  labels?: Labels;
  /** One of the application's redirect URLs; the email links to it with `?fox_invitation=<token>`. */
  redirectUrl?: string;
  /** 1-30, default 7. */
  expiresInDays?: number;
  inviterName?: string;
}

/** Input of `users.create`: at least one of `email`, `phone` (E.164) and `username`. */
export interface CreateUserInput {
  email?: string;
  phone?: string;
  username?: string;
  /** ISO 3166-1 alpha-2. Decides the region that stores the user. */
  country: string;
  name?: string;
  labels?: Labels;
  password?: string;
  /** You proved the address yourself. */
  emailVerified?: boolean;
  /** You proved the phone number yourself. */
  phoneVerified?: boolean;
  /** Values of the application's user fields. */
  profile?: Record<string, unknown>;
}

/** Filters of `users.list` (all optional; ANDed). */
export interface ListUsersQuery {
  /** Part of an email or name, or a full user ID. */
  q?: string;
  email?: string;
  status?: "active" | "locked" | "banned";
  /** `key:value`; several mean every one. */
  label?: string | string[];
  region?: string;
  country?: string;
  mfa?: "enabled" | "disabled";
  /** `false`: users whose email is not verified. */
  emailVerified?: boolean;
  /** `false`: users whose phone is not verified. */
  phoneVerified?: boolean;
  activeSince?: string;
  createdSince?: string;
  sort?: "created_at" | "-created_at" | "last_sign_in_at" | "-last_sign_in_at" | "name" | "-name";
  count?: boolean;
  limit?: number;
  cursor?: string;
}

/** A Support-role change waiting for an owner or admin (`202 approval_requested`). */
export interface ApprovalRequested {
  status: "approval_requested";
  request: { id: string; [k: string]: unknown };
}

/** What an owner identifier call answers: the user's identifiers now, or an approval request. */
export type OwnerIdentifierResult = { user?: User; identifiers?: Identifier[]; identifier?: Identifier; [k: string]: unknown } | ApprovalRequested;

/** `links.verify`: the link is good and still belongs to `user_id`'s `identifier`. */
export interface LinkVerification {
  valid: true;
  user_id: string;
  identifier: { kind: IdentifierKind; value: string; id?: string; [k: string]: unknown };
}

/** Credentials of the application's own client at a provider. */
export interface ProviderCredentials {
  /** Google, Microsoft, GitHub. */
  clientId?: string;
  clientSecret?: string;
  /** Apple: the Services ID, team ID, key ID and the text of the `.p8` key file. */
  servicesId?: string;
  teamId?: string;
  keyId?: string;
  privateKey?: string;
}

export interface AdminOptions {
  /**
   * A secret key (`sk_live_…`) for one application, or an organization API key (`fk_live_…`)
   * for all applications. Creating applications needs an organization key. Keep it on the server.
   */
  apiKey?: string;
  /** Same as `apiKey`; reads well with `process.env.FOXLOGIN_SECRET_KEY`. Wins when both are set. */
  secretKey?: string;
  /**
   * Management API host instead of the discovery document's `management_api` (tests,
   * self-hosting). The document is then read from this host, whose host is trusted.
   * Default: the `FOXLOGIN_BASE_URL` environment variable when set (and no `discoveryUrl`).
   */
  baseUrl?: string;
  /** Where to read the discovery document. Default: `baseUrl`, else https://api.foxlogin.app. */
  discoveryUrl?: string;
  /** Extra hosts the discovery document may name (see the README, "Hosts and paths"). */
  allowedHosts?: string[];
  fetch?: typeof fetch;
}

/**
 * Management API client for your backend. Pass a secret key (`sk_live_…`) for one application,
 * or an organization API key (`fk_live_…`) for all applications.
 */
export class FoxLoginAdmin {
  private readonly base: string | null;
  private readonly key: string;
  private readonly fetchImpl: typeof fetch;
  private readonly discovery: Discovery;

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
    const base = opts.baseUrl ?? (opts.discoveryUrl ? undefined : envBaseUrl());
    this.base = base ? base.replace(/\/+$/, "") : null;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.discovery = serverDiscovery({ discoveryUrl: opts.discoveryUrl, baseUrl: this.base ?? undefined, allowedHosts: opts.allowedHosts, fetch: opts.fetch });
  }

  /** The discovery document in use (see `FoxLogin.getDiscovery`). */
  getDiscovery(): Promise<DiscoveryDocument> {
    return this.discovery.get();
  }

  /**
   * Sends any Management API operation of the discovery document by its name (`operationId`
   * in the API reference), also one newer than this package, with the key as Bearer:
   * `admin.request("users.sessions.revoke_all", { params: { app_id, user_id } })`. `{name}`
   * placeholders of the path come from `params`. Throws `FoxLoginError` like the typed methods.
   */
  async request<T = unknown>(operation: string, opts: RequestOptions = {}): Promise<T> {
    const doc = await this.discovery.get();
    const op = operationOf(doc, operation);
    if (op.server !== "management") {
      throw new FoxLoginError({ status: 0, code: "wrong_server", message: `"${operation}" is not a Management API operation (server "${op.server}"); end-user operations go through the FoxLogin client.`, retryable: false, details: { server: op.server } });
    }
    const host = this.base ?? doc.management_api;
    return request<T>(this.fetchImpl, `${host}${fillPath(op, opts.params, opts.query)}`, { method: op.method, headers: { authorization: `Bearer ${this.key}` }, body: opts.body });
  }

  private call<T>(operation: string, params: Record<string, string>, body?: unknown, query?: Record<string, unknown>): Promise<T> {
    return this.request<T>(operation, { params, body, query });
  }

  readonly applications = {
    create: (input: {
      name: string;
      region: "EU" | "TR";
      sector?: string;
      userCountries?: string[];
      countryRestriction?: { mode: "all" | "only_listed"; countries: string[] };
      /** Signature algorithm of the session tokens: `EdDSA` (default) or `ML-DSA-44`. */
      tokenAlg?: TokenAlg;
      /** Same as `tokenAlg`, under its API name. */
      token_alg?: TokenAlg;
    }) =>
      this.call<Application>("applications.create", {}, {
        name: input.name,
        region: input.region,
        sector: input.sector,
        user_countries: input.userCountries ?? [],
        country_restriction: input.countryRestriction,
        token_alg: input.tokenAlg ?? input.token_alg,
      }),
    list: () => this.call<{ data: Application[] }>("applications.list", {}),
    get: (appId: string) => this.call<Application>("applications.get", { app_id: appId }),
    /**
     * Changes settings of an application; send only what changes. The body is sent under the
     * API's names: `sign_in`, `mfa`, `passkeys`, `hosted` are merged key by key, the others
     * replace the stored value. `{ sign_in: { username: true } }` lets users sign in with their
     * username (needs the `username` user field on, else `400 username_field_off`).
     */
    update: (appId: string, input: ApplicationUpdate) =>
      this.call<Application>("applications.update", { app_id: appId }, input),
  };

  /**
   * Session tokens checked by Fox Login. **Server only**: never call it from a browser or an
   * app (a request with `Origin` or `Sec-Fetch-Site` is refused with
   * `403 secret_key_in_browser`, and the key must not be there anyway). Local `verifyToken`
   * stays the default and is faster; this is a fallback for a platform that cannot verify an
   * algorithm locally. Needs the `users:read` scope. Like local verification it does not check
   * whether the session was revoked. An invalid token is `401 invalid_token`.
   */
  readonly tokens = {
    verify: (appId: string, token: string) =>
      this.call<{ valid: true; alg: TokenAlg; claims: SessionClaims }>("applications.tokens.verify", { app_id: appId }, { token }),
  };

  /** The organization of an organization API key (`fk_live_…`). */
  readonly organization = {
    /**
     * For an organization an AI agent opened over the MCP server: the link a person opens to
     * claim it, `{claim_url}`. `409 already_claimed`, `404 not_agent_account`.
     */
    claimLink: () => this.call<{ claim_url: string }>("organization.claim_link", {}),
  };

  /**
   * Signed links (magic links, password reset and verification links, invitations, dispute
   * links) are bound to the user and the identifier they were sent to.
   */
  readonly links = {
    /**
     * Checks a link token on your backend: `{valid: true, user_id, identifier}` while it still
     * belongs to that user and value; `410 link_stale` once the value changed or the user is
     * gone. `expectEmail` / `expectUserId` must match too (else `link_stale`).
     */
    verify: (token: string, opts: { expectEmail?: string; expectUserId?: string } = {}) =>
      this.call<LinkVerification>("links.verify", {}, {
        token,
        ...(opts.expectEmail !== undefined ? { expect_email: opts.expectEmail } : {}),
        ...(opts.expectUserId !== undefined ? { expect_user_id: opts.expectUserId } : {}),
      }),
  };

  readonly users = {
    /**
     * Creates a user with at least one identifier (`email`, `phone` in E.164, `username`) of
     * the kinds the application uses. Values start unverified unless you vouch for them
     * (`emailVerified`, `phoneVerified`). `409 email_exists` / `identifier_taken` with the
     * holder in `details.user_id`.
     */
    create: async (appId: string, input: CreateUserInput): Promise<User> => {
      if (![input.email, input.phone, input.username, input.profile?.phone, input.profile?.username].some((v) => typeof v === "string" && v.trim())) {
        throw new FoxLoginError({ status: 0, code: "missing_identifier", message: "Give the user an email, a phone number or a username.", details: { field: "identifier" } });
      }
      return this.call<User>("users.create", { app_id: appId }, {
        ...(input.email !== undefined ? { email: input.email } : {}),
        ...(input.phone !== undefined ? { phone: input.phone } : {}),
        ...(input.username !== undefined ? { username: input.username } : {}),
        country: input.country,
        name: input.name,
        labels: input.labels ?? {},
        password: input.password,
        email_verified: input.emailVerified ?? false,
        ...(input.phoneVerified !== undefined ? { phone_verified: input.phoneVerified } : {}),
        ...(input.profile !== undefined ? { profile: input.profile } : {}),
      });
    },
    /**
     * Users of every region, newest first, with filters. `emailVerified: false` /
     * `phoneVerified: false` find users who still have to verify.
     */
    list: (appId: string, query: ListUsersQuery = {}) =>
      this.call<{ data: User[]; next_cursor: string | null; partial: boolean; regions_unavailable: string[]; total?: number }>("users.list", { app_id: appId }, undefined, {
        q: query.q,
        email: query.email,
        status: query.status,
        label: query.label,
        region: query.region,
        country: query.country,
        mfa: query.mfa,
        email_verified: query.emailVerified,
        phone_verified: query.phoneVerified,
        active_since: query.activeSince,
        created_since: query.createdSince,
        sort: query.sort,
        count: query.count,
        limit: query.limit,
        cursor: query.cursor,
      }),
    /**
     * Changes the name or profile values. Sign-in identifiers (email, phone, username) are not
     * changed here any more: `409 identifier_change_required`; use `users.identifiers` (the
     * owner changes them directly: no codes, no 2FA).
     */
    update: (appId: string, userId: string, input: { name?: string | null; profile?: Record<string, unknown> }) =>
      this.call<User>("users.update", { app_id: appId, user_id: userId }, input),
    /**
     * Replaces all of the user's labels (`{}` removes them). Users cannot pick labels at
     * sign-up: let them choose in your app and set the choice here with the secret key.
     */
    setLabels: (appId: string, userId: string, labels: Labels) =>
      this.call<Labels>("users.labels.set", { app_id: appId, user_id: userId }, labels),
    /** Lifts the freeze a dispute put on the user's identifier changes. */
    unfreeze: (appId: string, userId: string) =>
      this.call<User | ApprovalRequested>("users.unfreeze", { app_id: appId, user_id: userId }),
    /**
     * The user's sign-in identifiers as the owner manages them. Owner-set values start
     * unverified (`source: "owner"`), the user's channels are notified, and a dashboard
     * Support member's call becomes `202 {status: "approval_requested", request}`.
     */
    identifiers: {
      list: (appId: string, userId: string) =>
        this.call<{ identifiers: Identifier[]; frozen?: boolean; [k: string]: unknown }>("users.identifiers.list", { app_id: appId, user_id: userId }),
      add: (appId: string, userId: string, input: { kind: IdentifierKind; value: string; primary?: boolean }) =>
        this.call<OwnerIdentifierResult>("users.identifiers.create", { app_id: appId, user_id: userId }, input),
      update: (appId: string, userId: string, identifierId: string, input: { value?: string; primary?: boolean }) =>
        this.call<OwnerIdentifierResult>("users.identifiers.update", { app_id: appId, user_id: userId, identifier_id: identifierId }, input),
      delete: (appId: string, userId: string, identifierId: string) =>
        this.call<OwnerIdentifierResult | undefined>("users.identifiers.delete", { app_id: appId, user_id: userId, identifier_id: identifierId }),
    },
    get: (appId: string, userId: string) =>
      this.call<User>("users.get", { app_id: appId, user_id: userId }),
    /**
     * Up to 100 users by ID in one call, from every region, in the order asked. IDs that are
     * not users of the application come back in `not_found`; when a region does not answer,
     * `partial` is true and the region is in `regions_unavailable`.
     */
    batch: (appId: string, ids: string[]) =>
      this.call<{ data: User[]; not_found: string[]; regions_unavailable: string[]; partial: boolean }>(
        "users.batch",
        { app_id: appId },
        { ids },
      ),
    /** The user's passkeys, oldest first. No key material. */
    listPasskeys: (appId: string, userId: string) =>
      this.call<{ data: Passkey[] }>("users.passkeys.list", { app_id: appId, user_id: userId }),
    /** Removes one passkey of the user. Open sessions stay open. */
    deletePasskey: (appId: string, userId: string, passkeyId: string) =>
      this.call<void>("users.passkeys.delete", { app_id: appId, user_id: userId, passkey_id: passkeyId }),
  };

  /** End-user invitations: email a person a single-use link to become a user. */
  readonly invitations = {
    create: (appId: string, input: InvitationInput) =>
      this.call<UserInvitation>("invitations.create", { app_id: appId }, {
        email: input.email,
        country: input.country,
        name: input.name,
        profile: input.profile,
        labels: input.labels,
        redirect_url: input.redirectUrl,
        expires_in_days: input.expiresInDays,
        inviter_name: input.inviterName,
      }),
    /**
     * Invites up to 50 addresses with the same settings. Each address succeeds or fails on
     * its own: `data` has one entry per address with `status` `created` or `failed`.
     */
    bulk: (appId: string, input: { emails: string[]; country: string; labels?: Labels; redirectUrl?: string; expiresInDays?: number; inviterName?: string }) =>
      this.call<{
        data: { email: string; status: "created" | "failed"; invitation?: UserInvitation; error?: { code: string; message: string; details?: Record<string, unknown> } }[];
        created: number;
        failed: number;
      }>("invitations.create_bulk", { app_id: appId }, {
        emails: input.emails,
        country: input.country,
        labels: input.labels,
        redirect_url: input.redirectUrl,
        expires_in_days: input.expiresInDays,
        inviter_name: input.inviterName,
      }),
    /** Invitations from every region, newest first. */
    list: (appId: string, query: { status?: UserInvitation["status"]; email?: string; limit?: number; cursor?: string } = {}) => {
      return this.call<{
        data: UserInvitation[];
        next_cursor: string | null;
        partial: boolean;
        regions_unavailable: string[];
        counts: { pending: number; accepted: number; revoked: number; expired: number };
      }>("invitations.list", { app_id: appId }, undefined, query);
    },
    get: (appId: string, invitationId: string) =>
      this.call<UserInvitation>("invitations.get", { app_id: appId, invitation_id: invitationId }),
    /** The link stops working at once. An accepted invitation is `409 invitation_not_pending`. */
    revoke: (appId: string, invitationId: string) =>
      this.call<UserInvitation>("invitations.revoke", { app_id: appId, invitation_id: invitationId }),
    /** Emails a new token and starts the expiry period again. */
    resend: (appId: string, invitationId: string) =>
      this.call<UserInvitation>("invitations.resend", { app_id: appId, invitation_id: invitationId }),
  };

  /** Social login providers of an application: Google, Microsoft, GitHub, Apple. */
  readonly providers = {
    list: (appId: string) => this.call<{ data: Provider[] }>("applications.providers.list", { app_id: appId }),
    get: (appId: string, provider: SocialProvider) =>
      this.call<Provider>("applications.providers.get", { app_id: appId, provider }),
    /**
     * Turns a provider on or off and stores the application's own client for it. Only the
     * fields sent change. Secrets are stored encrypted and never returned.
     */
    update: (appId: string, provider: SocialProvider, input: { enabled?: boolean; mode?: "platform" | "custom"; credentials?: ProviderCredentials }) =>
      this.call<Provider>("applications.providers.set", { app_id: appId, provider }, {
        enabled: input.enabled,
        mode: input.mode,
        credentials: input.credentials && {
          client_id: input.credentials.clientId,
          client_secret: input.credentials.clientSecret,
          services_id: input.credentials.servicesId,
          team_id: input.credentials.teamId,
          key_id: input.credentials.keyId,
          private_key: input.credentials.privateKey,
        },
      }),
  };
}

/**
 * `FoxLoginServer` is `FoxLoginAdmin` under the name that pairs with `FoxLoginFrontend`:
 * `import { FoxLoginServer, verifyToken } from "foxlogin/server"`. Server only.
 */
export { FoxLoginAdmin as FoxLoginServer };
export type { AdminOptions as FoxLoginServerOptions };
