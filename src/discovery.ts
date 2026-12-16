import { FoxLoginError } from "./errors.js";

/** Where `GET /.well-known/foxlogin-configuration` lives on every Fox Login host. */
export const DISCOVERY_PATH = "/.well-known/foxlogin-configuration";
/** The one built-in address: the Management API host. */
export const DEFAULT_DISCOVERY_BASE = "https://api.foxlogin.app";

/** The environment variable that overrides the deployment's base URL (e.g. staging). */
export const BASE_URL_ENV = "FOXLOGIN_BASE_URL";

/**
 * `FOXLOGIN_BASE_URL` from the environment (Node, Bun, Deno with `process`), without trailing
 * slashes; `undefined` when unset, empty, or there is no `process` (browsers). It names the
 * deployment's root, where the discovery document is served (`https://api-staging.foxlogin.app`).
 */
export function envBaseUrl(): string | undefined {
  try {
    const v = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[BASE_URL_ENV];
    return typeof v === "string" && v.trim() ? v.trim().replace(/\/+$/, "") : undefined;
  } catch {
    return undefined;
  }
}
export const DEFAULT_ISSUER = "https://api.foxlogin.app";
export const DEFAULT_JWKS_URI = "https://api.foxlogin.app/.well-known/jwks.json";
/** Format versions of the document this SDK reads. */
const KNOWN_VERSIONS = [1];
const DEFAULT_MAX_AGE_S = 300;
/** After a failed fetch the next one waits this long (calls use the last copy or the built-ins). */
const RETRY_AFTER_FAILURE_MS = 60_000;
const FETCH_TIMEOUT_MS = 5_000;

/** Which kind of server answers an operation (`docs/discovery.md`). */
export type ServerKind = "management" | "region" | "hosted" | "callback";

export interface DiscoveryOperation {
  method: string;
  /** Full path with `{name}` placeholders, e.g. `/v1/applications/{app_id}`. */
  path: string;
  server: ServerKind | string;
  also?: string[];
}

export interface DiscoveryRegion {
  host: string;
  jwks_uri?: string;
  /** Only `active` exists today; a region with another status gets no new sign-ins. */
  status?: string;
}

/** `GET /.well-known/foxlogin-configuration`: which servers exist and which one does what. */
export interface DiscoveryDocument {
  version: number;
  issuer: string;
  management_api: string;
  callback?: string;
  default_region?: string;
  regions: Record<string, DiscoveryRegion>;
  jwks_uris: string[];
  operations: Record<string, DiscoveryOperation>;
}

/**
 * The operations this SDK wraps, as the document lists them today. Used for an operation the
 * document does not list and when there is no document (first start with the network down).
 */
export const BUILTIN_OPERATIONS: Record<string, DiscoveryOperation> = {
  "applications.create": { method: "POST", path: "/v1/applications", server: "management" },
  "applications.get": { method: "GET", path: "/v1/applications/{app_id}", server: "management" },
  "applications.list": { method: "GET", path: "/v1/applications", server: "management" },
  "applications.providers.get": { method: "GET", path: "/v1/applications/{app_id}/providers/{provider}", server: "management" },
  "applications.providers.list": { method: "GET", path: "/v1/applications/{app_id}/providers", server: "management" },
  "applications.providers.set": { method: "PUT", path: "/v1/applications/{app_id}/providers/{provider}", server: "management" },
  "applications.tokens.verify": { method: "POST", path: "/v1/applications/{app_id}/tokens/verify", server: "management" },
  "applications.update": { method: "PATCH", path: "/v1/applications/{app_id}", server: "management" },
  "client.app": { method: "GET", path: "/v1/client/app", server: "region" },
  "client.check": { method: "POST", path: "/v1/client/check", server: "region" },
  "client.hosted.authorize": { method: "POST", path: "/v1/client/hosted/authorize", server: "region" },
  "client.hosted.token": { method: "POST", path: "/v1/client/hosted/token", server: "region" },
  "client.identifiers.changes.cancel": { method: "DELETE", path: "/v1/client/identifiers/changes/{change_id}", server: "region" },
  "client.identifiers.changes.confirm": { method: "POST", path: "/v1/client/identifiers/changes/{change_id}/confirm", server: "region" },
  "client.identifiers.changes.create": { method: "POST", path: "/v1/client/identifiers/changes", server: "region" },
  "client.identifiers.changes.factor": { method: "POST", path: "/v1/client/identifiers/changes/{change_id}/factor", server: "region" },
  "client.identifiers.changes.old_code": { method: "POST", path: "/v1/client/identifiers/changes/{change_id}/old_code", server: "region" },
  "client.identifiers.changes.passkey.options": { method: "POST", path: "/v1/client/identifiers/changes/{change_id}/passkey/options", server: "region" },
  "client.identifiers.changes.resend": { method: "POST", path: "/v1/client/identifiers/changes/{change_id}/resend", server: "region" },
  "client.identifiers.dispute": { method: "POST", path: "/v1/client/identifiers/dispute", server: "region" },
  "client.identifiers.disputes.restore": { method: "POST", path: "/v1/client/identifiers/disputes/{dispute_id}/restore", server: "region" },
  "client.identifiers.list": { method: "GET", path: "/v1/client/identifiers", server: "region" },
  "client.identifiers.primary": { method: "POST", path: "/v1/client/identifiers/{identifier_id}/primary", server: "region" },
  "client.invitations.accept": { method: "POST", path: "/v1/client/invitations/accept", server: "region" },
  "client.invitations.lookup": { method: "POST", path: "/v1/client/invitations/lookup", server: "region" },
  "client.ip": { method: "GET", path: "/v1/client/ip", server: "region" },
  "client.locate": { method: "POST", path: "/v1/client/locate", server: "region" },
  "client.mfa.email.enable": { method: "POST", path: "/v1/client/mfa/email/enable", server: "region" },
  "client.mfa.email.remove": { method: "POST", path: "/v1/client/mfa/email/remove", server: "region" },
  "client.mfa.email.send": { method: "POST", path: "/v1/client/mfa/email/send", server: "region" },
  "client.mfa.email.setup": { method: "POST", path: "/v1/client/mfa/email/setup", server: "region" },
  "client.mfa.sms.enable": { method: "POST", path: "/v1/client/mfa/sms/enable", server: "region" },
  "client.mfa.sms.remove": { method: "POST", path: "/v1/client/mfa/sms/remove", server: "region" },
  "client.mfa.sms.send": { method: "POST", path: "/v1/client/mfa/sms/send", server: "region" },
  "client.mfa.sms.setup": { method: "POST", path: "/v1/client/mfa/sms/setup", server: "region" },
  "client.mfa.totp.disable": { method: "POST", path: "/v1/client/mfa/totp/disable", server: "region" },
  "client.mfa.totp.enable": { method: "POST", path: "/v1/client/mfa/totp/enable", server: "region" },
  "client.mfa.totp.setup": { method: "POST", path: "/v1/client/mfa/totp/setup", server: "region" },
  "client.oauth.email_code": { method: "POST", path: "/v1/client/oauth/email_code", server: "region" },
  "client.oauth.email_code.start": { method: "POST", path: "/v1/client/oauth/email_code/start", server: "region" },
  "client.oauth.complete": { method: "POST", path: "/v1/client/oauth/complete", server: "region" },
  "client.oauth.native": { method: "POST", path: "/v1/client/oauth/native", server: "region" },
  "client.oauth.link": { method: "POST", path: "/v1/client/oauth/link", server: "region" },
  "client.oauth.link.start": { method: "POST", path: "/v1/client/oauth/link/start", server: "region" },
  "client.oauth.token": { method: "POST", path: "/v1/client/oauth/token", server: "region" },
  "client.passkeys.delete": { method: "DELETE", path: "/v1/client/passkeys/{passkey_id}", server: "region" },
  "client.passkeys.list": { method: "GET", path: "/v1/client/passkeys", server: "region" },
  "client.passkeys.register.finish": { method: "POST", path: "/v1/client/passkeys/register/finish", server: "region" },
  "client.passkeys.register.start": { method: "POST", path: "/v1/client/passkeys/register/start", server: "region" },
  "client.passkeys.update": { method: "PATCH", path: "/v1/client/passkeys/{passkey_id}", server: "region" },
  "client.password.change": { method: "POST", path: "/v1/client/password", server: "region" },
  "client.password_reset": { method: "POST", path: "/v1/client/password_reset", server: "region" },
  "client.password_reset.confirm": { method: "POST", path: "/v1/client/password_reset/confirm", server: "region" },
  "client.password_reset.link.check": { method: "POST", path: "/v1/client/password_reset/link/check", server: "region" },
  "client.password_reset.link.confirm": { method: "POST", path: "/v1/client/password_reset/link/confirm", server: "region" },
  "client.profile.get": { method: "GET", path: "/v1/client/profile", server: "region" },
  "client.profile.phone.confirm": { method: "POST", path: "/v1/client/profile/phone/confirm", server: "region" },
  "client.profile.phone.remove": { method: "POST", path: "/v1/client/profile/phone/remove", server: "region" },
  "client.profile.phone.start": { method: "POST", path: "/v1/client/profile/phone/start", server: "region" },
  "client.profile.update": { method: "PATCH", path: "/v1/client/profile", server: "region" },
  "client.requirements.complete": { method: "POST", path: "/v1/client/requirements/complete", server: "region" },
  "client.sessions.list": { method: "GET", path: "/v1/client/sessions", server: "region" },
  "client.sessions.revoke": { method: "DELETE", path: "/v1/client/sessions/{session_id}", server: "region" },
  "client.sessions.revoke_others": { method: "POST", path: "/v1/client/sessions/revoke_others", server: "region" },
  "client.sign_in": { method: "POST", path: "/v1/client/sign_in", server: "region" },
  "client.sign_in.code": { method: "POST", path: "/v1/client/sign_in/code", server: "region" },
  "client.sign_in.code.verify": { method: "POST", path: "/v1/client/sign_in/code/verify", server: "region" },
  "client.sign_in.email_code": { method: "POST", path: "/v1/client/sign_in/email_code", server: "region" },
  "client.sign_in.email_code.verify": { method: "POST", path: "/v1/client/sign_in/email_code/verify", server: "region" },
  "client.sign_in.magic_link": { method: "POST", path: "/v1/client/sign_in/magic_link", server: "region" },
  "client.sign_in.magic_link.code": { method: "POST", path: "/v1/client/sign_in/magic_link/code", server: "region" },
  "client.sign_in.magic_link.verify": { method: "POST", path: "/v1/client/sign_in/magic_link/verify", server: "region" },
  "client.sign_in.mfa": { method: "POST", path: "/v1/client/sign_in/mfa", server: "region" },
  "client.sign_in.mfa.email": { method: "POST", path: "/v1/client/sign_in/mfa/email", server: "region" },
  "client.sign_in.mfa.passkey": { method: "POST", path: "/v1/client/sign_in/mfa/passkey", server: "region" },
  "client.sign_in.mfa.passkey.verify": { method: "POST", path: "/v1/client/sign_in/mfa/passkey/verify", server: "region" },
  "client.sign_in.mfa.sms": { method: "POST", path: "/v1/client/sign_in/mfa/sms", server: "region" },
  "client.sign_in.passkey": { method: "POST", path: "/v1/client/sign_in/passkey", server: "region" },
  "client.sign_in.passkey.verify": { method: "POST", path: "/v1/client/sign_in/passkey/verify", server: "region" },
  "client.sign_in.sms": { method: "POST", path: "/v1/client/sign_in/sms", server: "region" },
  "client.sign_in.sms.verify": { method: "POST", path: "/v1/client/sign_in/sms/verify", server: "region" },
  "client.sign_out": { method: "POST", path: "/v1/client/sign_out", server: "region" },
  "client.sign_up": { method: "POST", path: "/v1/client/sign_up", server: "region" },
  "client.sign_up.code": { method: "POST", path: "/v1/client/sign_up/code", server: "region" },
  "client.sign_up.complete": { method: "POST", path: "/v1/client/sign_up/complete", server: "region" },
  "client.sign_up.start": { method: "POST", path: "/v1/client/sign_up/start", server: "region" },
  "client.sign_up.verify": { method: "POST", path: "/v1/client/sign_up/verify", server: "region" },
  "client.social_accounts.delete": { method: "DELETE", path: "/v1/client/social_accounts/{provider}", server: "region" },
  "client.social_accounts.finish": { method: "POST", path: "/v1/client/social_accounts/finish", server: "region" },
  "client.social_accounts.list": { method: "GET", path: "/v1/client/social_accounts", server: "region" },
  "client.social_accounts.native": { method: "POST", path: "/v1/client/social_accounts/native", server: "region" },
  "client.social_accounts.start": { method: "POST", path: "/v1/client/social_accounts/{provider}/start", server: "region" },
  "client.step_up": { method: "POST", path: "/v1/client/step_up", server: "region" },
  "client.step_up.passkey": { method: "POST", path: "/v1/client/step_up/passkey", server: "region" },
  "client.step_up.passkey.verify": { method: "POST", path: "/v1/client/step_up/passkey/verify", server: "region" },
  "client.token.refresh": { method: "POST", path: "/v1/client/token", server: "region" },
  "discovery.get": { method: "GET", path: "/.well-known/foxlogin-configuration", server: "management" },
  "hosted.reset_password": { method: "GET", path: "/hosted/reset-password", server: "hosted" },
  "hosted.sign_in": { method: "GET", path: "/hosted/sign-in", server: "hosted" },
  "hosted.sign_out": { method: "GET", path: "/hosted/sign-out", server: "hosted" },
  "hosted.sign_up": { method: "GET", path: "/hosted/sign-up", server: "hosted" },
  "invitations.create": { method: "POST", path: "/v1/applications/{app_id}/invitations", server: "management" },
  "invitations.create_bulk": { method: "POST", path: "/v1/applications/{app_id}/invitations/bulk", server: "management" },
  "invitations.get": { method: "GET", path: "/v1/applications/{app_id}/invitations/{invitation_id}", server: "management" },
  "invitations.list": { method: "GET", path: "/v1/applications/{app_id}/invitations", server: "management" },
  "invitations.resend": { method: "POST", path: "/v1/applications/{app_id}/invitations/{invitation_id}/resend", server: "management" },
  "invitations.revoke": { method: "POST", path: "/v1/applications/{app_id}/invitations/{invitation_id}/revoke", server: "management" },
  "keys.jwks": { method: "GET", path: "/.well-known/jwks.json", server: "management" },
  "links.verify": { method: "POST", path: "/v1/links/verify", server: "management" },
  "oauth.google.start": { method: "GET", path: "/v1/oauth/google/start", server: "hosted" },
  "oauth.start": { method: "GET", path: "/v1/oauth/{provider}/start", server: "hosted" },
  "organization.claim_link": { method: "POST", path: "/v1/claim-link", server: "management" },
  "users.batch": { method: "POST", path: "/v1/applications/{app_id}/users/batch", server: "management" },
  "users.create": { method: "POST", path: "/v1/applications/{app_id}/users", server: "management" },
  "users.get": { method: "GET", path: "/v1/applications/{app_id}/users/{user_id}", server: "management" },
  "users.identifiers.create": { method: "POST", path: "/v1/applications/{app_id}/users/{user_id}/identifiers", server: "management" },
  "users.identifiers.delete": { method: "DELETE", path: "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", server: "management" },
  "users.identifiers.list": { method: "GET", path: "/v1/applications/{app_id}/users/{user_id}/identifiers", server: "management" },
  "users.identifiers.update": { method: "PATCH", path: "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", server: "management" },
  "users.labels.set": { method: "PUT", path: "/v1/applications/{app_id}/users/{user_id}/labels", server: "management" },
  "users.list": { method: "GET", path: "/v1/applications/{app_id}/users", server: "management" },
  "users.passkeys.delete": { method: "DELETE", path: "/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}", server: "management" },
  "users.passkeys.list": { method: "GET", path: "/v1/applications/{app_id}/users/{user_id}/passkeys", server: "management" },
  "users.unfreeze": { method: "POST", path: "/v1/applications/{app_id}/users/{user_id}/unfreeze", server: "management" },
  "users.update": { method: "PATCH", path: "/v1/applications/{app_id}/users/{user_id}", server: "management" },
};

/** The built-in document: today's hosts. Regions are not listed: any region is `https://<code>.auth.foxlogin.app`. */
export function builtinDocument(): DiscoveryDocument {
  return {
    version: 1,
    issuer: DEFAULT_ISSUER,
    management_api: DEFAULT_DISCOVERY_BASE,
    callback: "https://callback.foxlogin.app",
    default_region: "EU",
    regions: {},
    jwks_uris: [DEFAULT_JWKS_URI],
    operations: { ...BUILTIN_OPERATIONS },
  };
}

/** The built-in host of a region: `https://<code>.auth.foxlogin.app`. */
export function builtinRegionHost(region: string): string {
  return `https://${region.toLowerCase()}.auth.foxlogin.app`;
}

const trimSlash = (s: string) => s.replace(/\/+$/, "");

/**
 * The host check (`docs/sdk-spec.md`, "Host check"): `https` and `foxlogin.app` or a name
 * under it; or a host the developer trusted explicitly (`allowedHosts`, the host of a custom
 * `baseUrl` / `discoveryUrl`), which may use `http` only on `localhost` / `127.0.0.1` / `::1`.
 */
export class HostPolicy {
  private readonly trusted: { origin?: string; hostname?: string }[] = [];

  constructor(explicit: (string | undefined)[] = [], allowedHosts: string[] = []) {
    for (const u of explicit) {
      if (!u) continue;
      try {
        this.trusted.push({ hostname: new URL(u).hostname.toLowerCase() });
      } catch {
        /* not a URL: ignored */
      }
    }
    for (const h of allowedHosts) {
      const v = h.trim().toLowerCase();
      if (!v) continue;
      if (v.includes("://")) {
        try {
          this.trusted.push({ origin: new URL(v).origin });
        } catch {
          /* ignored */
        }
      } else this.trusted.push({ hostname: v.replace(/^\[|\]$/g, "") });
    }
  }

  allows(url: unknown): boolean {
    if (typeof url !== "string") return false;
    let u: URL;
    try {
      u = new URL(url);
    } catch {
      return false;
    }
    if (u.username || u.password) return false;
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (u.protocol === "https:" && (host === "foxlogin.app" || host.endsWith(".foxlogin.app"))) return true;
    const explicit = this.trusted.some((t) => (t.origin ? t.origin === u.origin : t.hostname === host));
    if (!explicit) return false;
    if (u.protocol === "https:") return true;
    return u.protocol === "http:" && (host === "localhost" || host === "127.0.0.1" || host === "::1");
  }
}

/** Parses and checks a document; null when it is not one this SDK can use. */
export function checkDocument(raw: unknown, policy: HostPolicy): DiscoveryDocument | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const d = raw as Record<string, unknown>;
  if (typeof d.version !== "number" || !KNOWN_VERSIONS.includes(d.version)) return null;
  if (!policy.allows(d.management_api)) return null;
  const regions: Record<string, DiscoveryRegion> = {};
  if (!d.regions || typeof d.regions !== "object" || Array.isArray(d.regions)) return null;
  for (const [code, r] of Object.entries(d.regions as Record<string, unknown>)) {
    const reg = r as Record<string, unknown> | null;
    if (!reg || typeof reg !== "object" || !policy.allows(reg.host)) return null;
    if (reg.jwks_uri !== undefined && !policy.allows(reg.jwks_uri)) return null;
    regions[code.toUpperCase()] = {
      host: trimSlash(reg.host as string),
      ...(typeof reg.jwks_uri === "string" ? { jwks_uri: reg.jwks_uri } : {}),
      ...(typeof reg.status === "string" ? { status: reg.status } : {}),
    };
  }
  const jwks = d.jwks_uris ?? [];
  if (!Array.isArray(jwks) || !jwks.every((u) => policy.allows(u))) return null;
  const operations: Record<string, DiscoveryOperation> = {};
  if (!d.operations || typeof d.operations !== "object" || Array.isArray(d.operations)) return null;
  for (const [name, o] of Object.entries(d.operations as Record<string, unknown>)) {
    const op = o as Record<string, unknown> | null;
    // A malformed entry is skipped (the built-in one, if any, is used for it).
    if (!op || typeof op.method !== "string" || typeof op.path !== "string" || !op.path.startsWith("/") || typeof op.server !== "string") continue;
    operations[name] = { method: op.method.toUpperCase(), path: op.path, server: op.server, ...(Array.isArray(op.also) ? { also: op.also.filter((a): a is string => typeof a === "string") } : {}) };
  }
  return {
    version: d.version,
    issuer: typeof d.issuer === "string" && d.issuer ? d.issuer : DEFAULT_ISSUER,
    management_api: trimSlash(d.management_api as string),
    ...(typeof d.callback === "string" ? { callback: d.callback } : {}),
    ...(typeof d.default_region === "string" ? { default_region: d.default_region.toUpperCase() } : {}),
    regions,
    jwks_uris: jwks as string[],
    operations,
  };
}

/** `max-age` of a `Cache-Control` header, in seconds; 300 without one. */
export function maxAgeOf(cacheControl: string | null): number {
  const m = /(?:^|,)\s*max-age\s*=\s*"?(\d+)"?/i.exec(cacheControl ?? "");
  return m?.[1] !== undefined ? Number(m[1]) : DEFAULT_MAX_AGE_S;
}

/** Where a client keeps the last good copy between page loads (the session storage). */
export interface DiscoveryStore {
  get(key: string): string | null | Promise<string | null>;
  set(key: string, value: string): void | Promise<void>;
}

export interface DiscoveryOptions {
  /** The URL of the document, or a base URL the well-known path is added to. */
  url: string;
  fetch: typeof fetch;
  policy: HostPolicy;
  /** Browser: no `If-None-Match` (it would need a CORS preflight); the browser cache revalidates. */
  browser: boolean;
  store?: DiscoveryStore;
}

interface Copy {
  doc: DiscoveryDocument;
  etag: string | null;
  fetchedAt: number;
  maxAge: number;
}

/** The URL of the document for a configured `baseUrl` / `discoveryUrl`. */
export function discoveryUrlOf(base: string): string {
  const b = trimSlash(base);
  return b.endsWith(DISCOVERY_PATH) ? b : `${b}${DISCOVERY_PATH}`;
}

/** `true` in a page or worker of a browser (not in Node, Deno or Bun servers). */
export function inBrowser(): boolean {
  const g = globalThis as { document?: unknown; WorkerGlobalScope?: unknown };
  return g.document !== undefined || g.WorkerGlobalScope !== undefined;
}

/**
 * Fetches the discovery document on first use and keeps it: in memory, and in the client's
 * storage when it has one. Fresh for `max-age`; after that calls use the copy while it is
 * revalidated in the background (`If-None-Match` outside browsers; `304` keeps it). A fetch that
 * fails, or a document that fails the checks, never fails a call: the last good copy is used,
 * and without one the built-in defaults.
 */
export class Discovery {
  readonly url: string;
  private copy: Copy | null = null;
  private restored: Promise<void> | null = null;
  private inflight: Promise<void> | null = null;
  private failedAt = 0;
  private readonly storeKey: string;

  constructor(private readonly opts: DiscoveryOptions) {
    this.url = discoveryUrlOf(opts.url);
    this.storeKey = `foxlogin:discovery:${this.url}`;
  }

  /** The document to use now (fetching it first when there is no copy at all). */
  async get(): Promise<DiscoveryDocument> {
    await this.restore();
    if (!this.copy) {
      if (Date.now() - this.failedAt >= RETRY_AFTER_FAILURE_MS) await this.refresh();
    } else if (this.stale()) {
      void this.refresh();
    }
    return this.current();
  }

  /** The document without waiting: the last good copy, else the built-ins. */
  current(): DiscoveryDocument {
    return this.copy?.doc ?? builtinDocument();
  }

  /** Whether the document in use came from a server (not the built-ins). */
  fetched(): boolean {
    return this.copy !== null;
  }

  /** The `ETag` of the copy in use. */
  etag(): string | null {
    return this.copy?.etag ?? null;
  }

  private stale(): boolean {
    return !!this.copy && Date.now() - this.copy.fetchedAt >= this.copy.maxAge * 1000 && Date.now() - this.failedAt >= RETRY_AFTER_FAILURE_MS;
  }

  /**
   * Fetches again unless the copy is younger than `ms` (an unknown key id must not make every
   * bad token read the document). Never throws.
   */
  async refreshIfOlder(ms: number): Promise<void> {
    const due = (!this.copy || Date.now() - this.copy.fetchedAt >= ms) && Date.now() - this.failedAt >= RETRY_AFTER_FAILURE_MS;
    if (due) await this.refresh();
  }

  /** Fetches (or revalidates) now; resolves when done. Never throws. */
  refresh(): Promise<void> {
    this.inflight ??= this.fetchNow().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private restore(): Promise<void> {
    this.restored ??= (async () => {
      const store = this.opts.store;
      if (!store) return;
      try {
        const raw = await store.get(this.storeKey);
        if (!raw || this.copy) return;
        const kept = JSON.parse(raw) as Partial<Copy>;
        const doc = checkDocument(kept.doc, this.opts.policy);
        if (doc && typeof kept.fetchedAt === "number" && typeof kept.maxAge === "number") {
          this.copy = { doc, etag: typeof kept.etag === "string" ? kept.etag : null, fetchedAt: kept.fetchedAt, maxAge: kept.maxAge };
        }
      } catch {
        /* a broken copy is ignored */
      }
    })();
    return this.restored;
  }

  private async fetchNow(): Promise<void> {
    const headers: Record<string, string> = { accept: "application/json" };
    const etag = this.copy?.etag;
    if (etag && !this.opts.browser) headers["if-none-match"] = etag;
    const init: RequestInit = { method: "GET", headers };
    if (this.opts.browser) init.cache = "no-cache";
    const timeout = (AbortSignal as { timeout?: (ms: number) => AbortSignal }).timeout;
    if (timeout) init.signal = timeout.call(AbortSignal, FETCH_TIMEOUT_MS);
    try {
      const res = await this.opts.fetch(this.url, init);
      const maxAge = maxAgeOf(res.headers.get("cache-control"));
      if (res.status === 304 && this.copy) {
        this.copy = { ...this.copy, fetchedAt: Date.now(), maxAge };
        this.failedAt = 0;
        await this.persist();
        return;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const doc = checkDocument(await res.json(), this.opts.policy);
      if (!doc) throw new Error("not a usable discovery document");
      this.copy = { doc, etag: res.headers.get("etag"), fetchedAt: Date.now(), maxAge };
      this.failedAt = 0;
      await this.persist();
    } catch {
      // The last good copy (or the built-ins) stays in use.
      this.failedAt = Date.now();
    }
  }

  private async persist(): Promise<void> {
    if (!this.opts.store || !this.copy) return;
    try {
      await this.opts.store.set(this.storeKey, JSON.stringify(this.copy));
    } catch {
      /* storage full or blocked: the copy stays in memory */
    }
  }
}

/** The operation's entry: from the document, else the built-in table. */
export function operationOf(doc: DiscoveryDocument, name: string): DiscoveryOperation {
  const op = doc.operations[name] ?? BUILTIN_OPERATIONS[name];
  if (!op) throw new FoxLoginError({ status: 0, code: "unknown_operation", message: `The discovery document has no operation "${name}".`, retryable: false });
  return op;
}

/** The path with `{name}` placeholders filled in (URL-encoded) and the query appended. */
export function fillPath(op: DiscoveryOperation, params: Record<string, string | number> = {}, query?: Record<string, unknown>): string {
  const path = op.path.replace(/\{([^}]+)\}/g, (_, name: string) => {
    const v = params[name];
    if (v === undefined || v === null || v === "") {
      throw new FoxLoginError({ status: 0, code: "missing_parameter", message: `The operation needs the path parameter "${name}".`, retryable: false, details: { field: name } });
    }
    return encodeURIComponent(String(v));
  });
  if (!query) return path;
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null) continue;
    if (Array.isArray(v)) for (const x of v) q.append(k, String(x));
    else q.set(k, String(v));
  }
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}

/** Options of `request(operation, …)`. */
export interface RequestOptions {
  /** Values for the `{name}` placeholders of the path. */
  params?: Record<string, string | number>;
  query?: Record<string, unknown>;
  body?: unknown;
}
