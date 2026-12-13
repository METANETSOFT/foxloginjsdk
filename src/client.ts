import { createPkce } from "./pkce.js";
import { Discovery, HostPolicy, builtinRegionHost, envBaseUrl, fillPath, inBrowser, operationOf, type DiscoveryDocument, type RequestOptions } from "./discovery.js";
import { FoxLoginError, request } from "./errors.js";
import type { InvitationInfo, LinkRequired, MagicLinkResult, MfaRequired, OwnSession, Passkey, PasskeyChallenge, RedirectResult, Session, SignInResult, SocialProvider, StepUpResult, TokenPair, User } from "./types.js";
import { isValidEmail, normalizePhone } from "./validate.js";

/** Where the session (refresh token and user) is kept between page loads. */
export interface SessionStorage {
  get(key: string): string | null | Promise<string | null>;
  set(key: string, value: string): void | Promise<void>;
  remove(key: string): void | Promise<void>;
}

/** Keeps the session in memory only: signed out after a reload. The safe default. */
export function memoryStorage(): SessionStorage {
  const m = new Map<string, string>();
  return { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), remove: (k) => void m.delete(k) };
}

/** Keeps the session in `localStorage`. Opt in only if you accept XSS exposure of the refresh token. */
export function localStorageStorage(): SessionStorage {
  return {
    get: (k) => globalThis.localStorage?.getItem(k) ?? null,
    set: (k, v) => globalThis.localStorage?.setItem(k, v),
    remove: (k) => globalThis.localStorage?.removeItem(k),
  };
}

export interface FoxLoginOptions {
  /** `pk_live_<region>_…` from the dashboard. The region is read from it. */
  publishableKey: string;
  /**
   * Override the entry region host (tests, self-hosting). The discovery document is then read
   * from this host, and its host is trusted by the host check (`http` only on localhost).
   */
  baseUrl?: string;
  /**
   * Where to read the discovery document (`/.well-known/foxlogin-configuration`): a full URL or
   * a host. Default: `baseUrl`, else the `FOXLOGIN_BASE_URL` environment variable (the
   * deployment root, e.g. `https://api-staging.foxlogin.app`; read where `process.env` exists),
   * else the host of the publishable key's region. Its host is
   * trusted by the host check.
   */
  discoveryUrl?: string;
  /**
   * Hosts the discovery document may name besides `foxlogin.app` and its subdomains (which
   * must use `https`): host names (`auth.example.com`) or origins (`http://localhost:8081`).
   * `http` is accepted only for `localhost`, `127.0.0.1` and `::1`. A document naming any
   * other host is not used (the last good copy or the built-in hosts are).
   */
  allowedHosts?: string[];
  /** Override region hosts, e.g. `{ EU: "http://localhost:8081", TR: "http://localhost:8082" }`. */
  regionHosts?: Record<string, string>;
  storage?: SessionStorage;
  fetch?: typeof fetch;
}

export type AuthState = { status: "signed_in"; user: User } | { status: "signed_out" };

interface Stored {
  /**
   * A host a region named for this account with `409 wrong_region` (`host_region` is set
   * then). Without `host_region` it is the host the sign-in went to, kept only by older
   * versions, and not used: calls after sign-in go to the host of the account's region.
   */
  host?: string;
  host_region?: string;
  user: User;
  refresh_token: string;
  access_token: string;
  expires_at: number;
  /** Missing in sessions stored by SDK versions before 0.10. */
  session_id?: string;
}

/** `pk_live_eu_…` → `eu`. */
export function regionFromPublishableKey(key: string): string {
  const m = /^pk_(?:live|test)_([a-z]{2})_/.exec(key);
  if (!m?.[1]) {
    throw new FoxLoginError({ status: 0, code: "invalid_publishable_key", message: "The publishable key must look like pk_live_<region>_…" });
  }
  return m[1];
}

/**
 * End-user client: sign-up, sign-in, sessions. One instance per application.
 *
 * ```ts
 * const fox = new FoxLogin({ publishableKey: "pk_live_eu_…" });
 * await fox.signUp({ email, password, country: "TR" });
 * await fox.verifySignUp({ email, code });
 * const token = await fox.getToken(); // send to your backend as Bearer
 * ```
 */

/** The hosted pages Fox Login serves for an application. */
export type HostedPage = "sign-in" | "sign-up" | "reset-password";

/** `prt_tr_…`, `fit_eu_…` → `TR`, `EU`; null when the token names no region. */
function regionOfToken(token: string, prefix: string): string | null {
  const m = new RegExp(`^${prefix}_([a-z]{2})_`).exec(token);
  return m?.[1] ? m[1].toUpperCase() : null;
}

/** The `rgn` claim of a JWT access token (read, not verified); null when it has none. */
function rgnOfToken(token: string | undefined): string | null {
  const part = token?.split(".")[1];
  if (!part) return null;
  try {
    const json = atob(part.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(part.length / 4) * 4, "="));
    const rgn = (JSON.parse(json) as { rgn?: unknown }).rgn;
    return typeof rgn === "string" && rgn.trim() ? rgn.toUpperCase() : null;
  } catch {
    return null;
  }
}

export interface FieldRule { mode: "off" | "optional" | "required"; editable: boolean }
export interface AppConfig {
  id: string;
  name: string;
  region: string;
  /**
   * `username` (since contract 0.11): the password sign-in also takes the username as
   * `identifier`; show "Email or username" on the form.
   */
  sign_in: { password: boolean; email_code: boolean; magic_link?: boolean; username?: boolean };
  /** `invitation_only`: hide the sign-up form; people join with `acceptInvitation`. */
  sign_up?: { mode: "public" | "invitation_only" };
  /** `link`: `startPasswordReset` emails a link to your reset page instead of a code. */
  password_reset?: { method: "code" | "link" };
  passkeys?: { enabled: boolean; rp_id?: string };
  providers: { google: { enabled: boolean }; microsoft?: { enabled: boolean }; github?: { enabled: boolean }; apple?: { enabled: boolean } };
  user_fields: {
    fields: Record<string, FieldRule>;
    custom: { key: string; label: string; type: "text" | "number" | "date" | "boolean" | "select" | "url"; mode: FieldRule["mode"]; editable: boolean; options?: string[] }[];
  };
  country_restriction: { mode: "all" | "only_listed"; countries: string[] };
  /** Users live in their country's region: hosts per region and the country → region map. */
  regions?: { hosts: Record<string, string>; countries: Record<string, string>; default: string };
}

/** Options of the client's `request(operation, …)`. */
export interface ClientRequestOptions extends RequestOptions {
  /**
   * Send it to this region's host. Default: the signed-in account's region, else the region of
   * the publishable key.
   */
  region?: string;
}

export class FoxLoginFrontend {
  /** The entry host: `baseUrl`, else the built-in host of the publishable key's region. */
  readonly baseUrl: string;
  /** Where hosts and paths come from: the discovery document, with built-in fallbacks. */
  /** @internal */ readonly discovery: Discovery;
  /** @internal */ readonly explicitBase: string | null;
  /** @internal */ readonly key: string;
  /** @internal */ readonly storage: SessionStorage;
  /** @internal */ readonly fetchImpl: typeof fetch;
  /** @internal */ readonly storageKey: string;
  /** @internal */ session: Stored | null = null;
  /** @internal */ loaded: Promise<void>;
  /** @internal */ refreshing: Promise<string | null> | null = null;
  /** @internal */ listeners = new Set<(s: AuthState) => void>();
  /** @internal */ readonly hostOverrides: Record<string, string>;
  /** The region of the publishable key (`EU` for `pk_live_eu_…`). */
  /** @internal */ readonly entryRegion: string;
  /** @internal */ config: Promise<AppConfig> | null = null;
  /** Email → host of its region (from sign-up or `locate`), so codes are checked where they were sent. */
  /** @internal */ emailHosts = new Map<string, string>();
  /** @internal */ mfaHosts = new Map<string, string>();
  /** The magic-link verifier, where there is no web storage to keep it in. */
  /** @internal */ magic: string | null = null;

  constructor(opts: FoxLoginOptions) {
    this.key = opts.publishableKey;
    this.explicitBase = opts.baseUrl ? opts.baseUrl.replace(/\/+$/, "") : null;
    this.baseUrl = this.explicitBase ?? builtinRegionHost(regionFromPublishableKey(opts.publishableKey));
    this.storage = opts.storage ?? memoryStorage();
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    // FOXLOGIN_BASE_URL (server-side rendering, Node scripts) names the deployment root, where the
    // document is read; region hosts then come from the document. Explicit options win.
    const env = opts.baseUrl || opts.discoveryUrl ? undefined : envBaseUrl();
    this.discovery = new Discovery({
      url: opts.discoveryUrl ?? env ?? this.baseUrl,
      fetch: this.fetchImpl,
      policy: new HostPolicy([opts.baseUrl, opts.discoveryUrl, env], opts.allowedHosts),
      browser: inBrowser(),
      store: this.storage,
    });
    this.storageKey = `foxlogin:${opts.publishableKey.slice(0, 24)}`;
    this.entryRegion = (/^pk_(?:live|test)_([a-z]{2})_/.exec(opts.publishableKey)?.[1] ?? "").toUpperCase();
    this.hostOverrides = Object.fromEntries(Object.entries(opts.regionHosts ?? {}).map(([k, v]) => [k.toUpperCase(), v.replace(/\/$/, "")]));
    this.loaded = this.load();
  }

  /** @internal */ async load(): Promise<void> {
    const raw = await this.storage.get(this.storageKey);
    if (raw) {
      try {
        this.session = JSON.parse(raw) as Stored;
      } catch {
        await this.storage.remove(this.storageKey);
      }
    }
  }

  /**
   * Host of a region: an override (`regionHosts`; `baseUrl` for the publishable key's region),
   * the discovery document, the application's map, or `https://<region>.auth.foxlogin.app`.
   */
  /** @internal */ async hostOf(region: string): Promise<string> {
    const r = region.toUpperCase();
    if (this.hostOverrides[r]) return this.hostOverrides[r];
    if (this.explicitBase && r === this.entryRegion) return this.explicitBase;
    const doc = await this.discovery.get();
    const fromDoc = doc.regions[r]?.host;
    if (fromDoc) return fromDoc;
    // The application's map is read from the entry host: the entry region falls back to the built-in host.
    if (r === this.entryRegion) return this.baseUrl;
    const cfg = await this.getAppConfig().catch(() => null);
    return cfg?.regions?.hosts?.[r] ?? builtinRegionHost(r);
  }

  /** The host of the publishable key's region (`baseUrl` when set). */
  /** @internal */ entryHost(): Promise<string> {
    return this.hostOf(this.entryRegion);
  }

  /** The entry host without waiting for the document (for the URL builders, which return at once). */
  /** @internal */ entryHostNow(): string {
    const override = this.hostOverrides[this.entryRegion];
    if (override) return override;
    return this.explicitBase ?? this.discovery.current().regions[this.entryRegion]?.host ?? this.baseUrl;
  }

  /** A browser URL at the entry host from the document already in hand (or the built-ins). */
  /** @internal */ urlNow(operation: string, params: Record<string, string>, q: URLSearchParams): string {
    return `${this.entryHostNow()}${fillPath(operationOf(this.discovery.current(), operation), params)}?${q}`;
  }

  /** Sends an operation of the discovery document (path and method from it) with the publishable key. */
  /** @internal */ async send<T>(operation: string, o: { host?: string; params?: Record<string, string | number>; query?: Record<string, unknown>; headers?: Record<string, string>; body?: unknown }): Promise<T> {
    const op = operationOf(await this.discovery.get(), operation);
    const host = o.host ?? (await this.entryHost());
    return request<T>(this.fetchImpl, `${host}${fillPath(op, o.params, o.query)}`, { method: op.method, headers: { "x-fox-publishable-key": this.key, ...o.headers }, body: o.body });
  }

  /**
   * The discovery document in use: which regions exist, their hosts and every operation's
   * method, path and kind of server. Fetched on first use and kept for its `max-age`; the
   * built-in defaults when Fox Login could not be reached yet.
   */
  getDiscovery(): Promise<DiscoveryDocument> {
    return this.discovery.get();
  }

  /**
   * Sends any end-user operation of the discovery document by its name (`operationId` in the
   * API reference), also one newer than this package: `{name}` placeholders of its path are
   * filled from `params`. It goes to the signed-in account's region with its access token
   * (follows one `409 wrong_region`), or before sign-in to the publishable key's region.
   * Throws `FoxLoginError` like the typed methods. Management operations need the secret key:
   * use `FoxLoginAdmin.request` from `foxlogin/server`; pages the browser opens (`hosted`)
   * have `operationUrl`.
   */
  async request<T = unknown>(operation: string, opts: ClientRequestOptions = {}): Promise<T> {
    const op = operationOf(await this.discovery.get(), operation);
    if (op.server !== "region") {
      throw new FoxLoginError({
        status: 0,
        code: "wrong_server",
        message: op.server === "hosted" ? `"${operation}" is a page the browser opens: use operationUrl().` : op.server === "management" ? `"${operation}" is a Management API operation: use FoxLoginAdmin.request() from "foxlogin/server" with a secret key.` : `"${operation}" is not called by SDKs (server "${op.server}").`,
        retryable: false,
        details: { server: op.server },
      });
    }
    const token = await this.getToken();
    const headers: Record<string, string> = token ? { authorization: `Bearer ${token}` } : {};
    const call = { params: opts.params, query: opts.query, body: opts.body, headers };
    if (opts.region) return this.send<T>(operation, { ...call, host: await this.hostOf(opts.region) });
    if (token) return this.atAccountHost<T>(operation, call);
    return this.send<T>(operation, call);
  }

  /**
   * The full URL of an operation, for pages the browser opens (`hosted` operations such as
   * `hosted.sign_in` or `oauth.start`): at `region`'s host, else the signed-in account's, else
   * the publishable key's.
   */
  async operationUrl(operation: string, opts: { params?: Record<string, string | number>; query?: Record<string, unknown>; region?: string } = {}): Promise<string> {
    const op = operationOf(await this.discovery.get(), operation);
    const host = opts.region ? await this.hostOf(opts.region) : await this.sessionHost();
    return `${host}${fillPath(op, opts.params, opts.query)}`;
  }

  /** Which region a country's users are stored in (from the application's map; TR → TR, others → EU). */
  async regionForCountry(country: string): Promise<string> {
    const cfg = await this.getAppConfig().catch(() => null);
    const c = country.trim().toUpperCase();
    return cfg?.regions?.countries?.[c] ?? cfg?.regions?.default ?? (c === "TR" ? "TR" : "EU");
  }

  /**
   * The region host where this address signs in (asks Fox Login once per address and caches
   * it). Fox Login answers without telling whether the address has an account.
   */
  /** The region host of the user with this phone number (SMS sign-in). */
  /** @internal */ async hostForPhone(phone: string): Promise<string> {
    const k = `phone:${normalizePhone(phone) ?? phone.trim()}`;
    const known = this.emailHosts.get(k);
    if (known) return known;
    let r: { region: string; host: string };
    try {
      r = await this.post<{ region: string; host: string }>("client.locate", { phone });
    } catch (e) {
      if (e instanceof FoxLoginError && (e.code === "rate_limited" || e.code === "invalid_publishable_key")) throw e;
      return this.entryHost();
    }
    const host = this.hostOverrides[r.region.toUpperCase()] ?? r.host.replace(/\/$/, "");
    this.emailHosts.set(k, host);
    return host;
  }

  /**
   * The region of a user, by email address, phone number or username, and its host. Fox Login
   * answers without telling whether the user exists (an unknown one gets the region asked).
   * The SDK calls it itself before a sign-in; call it to send your own calls to that host.
   */
  async locate(input: { email: string } | { phone: string } | { username: string }): Promise<{ region: string; host: string }> {
    const r = await this.post<{ region: string; host: string }>("client.locate", input);
    return { region: r.region, host: this.hostOverrides[r.region.toUpperCase()] ?? r.host.replace(/\/$/, "") };
  }

  /** The region host of the user with this username (username sign-in). */
  /** @internal */ async hostForUsername(username: string): Promise<string> {
    const k = `username:${username.trim().toLowerCase()}`;
    const known = this.emailHosts.get(k);
    if (known) return known;
    let host: string;
    try {
      host = (await this.locate({ username: username.trim() })).host;
    } catch (e) {
      if (e instanceof FoxLoginError && (e.code === "rate_limited" || e.code === "invalid_publishable_key")) throw e;
      return this.entryHost(); // servers before contract 0.11 do not locate usernames
    }
    this.emailHosts.set(k, host);
    return host;
  }

  /**
   * Host for a sign-in `identifier`: an address (with `@`) is located as an email; anything
   * else is located as a username when the application's `sign_in.username` is on, else the
   * entry host answers.
   */
  /** @internal */ async hostForIdentifier(identifier: string): Promise<string> {
    if (identifier.includes("@")) return this.hostForEmail(identifier);
    const cfg = await this.getAppConfig().catch(() => null);
    return cfg?.sign_in?.username ? this.hostForUsername(identifier) : this.entryHost();
  }

  /** @internal */ async hostForEmail(email: string): Promise<string> {
    const k = email.trim().toLowerCase();
    const known = this.emailHosts.get(k);
    if (known) return known;
    let r: { region: string; host: string };
    try {
      r = await this.post<{ region: string; host: string }>("client.locate", { email });
    } catch (e) {
      if (e instanceof FoxLoginError && (e.code === "rate_limited" || e.code === "invalid_publishable_key")) throw e;
      return this.entryHost(); // older servers: single region
    }
    const host = this.hostOverrides[r.region.toUpperCase()] ?? r.host.replace(/\/$/, "");
    this.emailHosts.set(k, host);
    return host;
  }

  /**
   * The region the signed-in account lives in: the user's `region`, else the `rgn` claim of the
   * access token, else the region in the user id (`usr_tr_…`). Null when none names one.
   */
  /** @internal */ accountRegion(s: Stored): string | null {
    const fromUser = typeof s.user?.region === "string" && s.user.region.trim() ? s.user.region : null;
    return (fromUser ?? rgnOfToken(s.access_token) ?? regionOfToken(s.user?.id ?? "", "usr"))?.toUpperCase() ?? null;
  }

  /**
   * Host of the region the signed-in account lives in: every call after sign-in (refresh,
   * sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
   * host the sign-in went to. The entry host when signed out.
   */
  /** @internal */ async sessionHost(): Promise<string> {
    await this.loaded;
    const s = this.session;
    if (!s) return this.entryHost();
    if (s.host && s.host_region) return s.host;
    const region = this.accountRegion(s);
    if (!region) return s.host ?? this.entryHost();
    // Overrides, then `baseUrl` for the entry region, then the discovery document.
    return this.hostOf(region);
  }

  /**
   * The host of the region the signed-in user's account lives in (the entry host when signed
   * out). For your own calls to the end-user API with `getToken()`.
   */
  accountHost(): Promise<string> {
    return this.sessionHost();
  }

  /** Remembers the host a `409 wrong_region` named for the signed-in account. */
  /** @internal */ async learnHost(e: FoxLoginError): Promise<string | null> {
    if (!(e.code === "wrong_region" && typeof e.details.host === "string")) return null;
    const region = String(e.details.region ?? "").toUpperCase();
    const host = this.hostOverrides[region] ?? e.details.host.replace(/\/$/, "");
    if (this.session) {
      this.session = { ...this.session, host, host_region: region || "?" };
      await this.storage.set(this.storageKey, JSON.stringify(this.session));
    }
    return host;
  }

  /** A call after sign-in at the account's host; follows one `409 wrong_region`. */
  /** @internal */ async atAccountHost<T>(operation: string, init: { headers?: Record<string, string>; body?: unknown; params?: Record<string, string | number>; query?: Record<string, unknown> }): Promise<T> {
    try {
      return await this.send<T>(operation, { ...init, host: await this.sessionHost() });
    } catch (e) {
      const next = e instanceof FoxLoginError ? await this.learnHost(e) : null;
      if (!next) throw e;
      return this.send<T>(operation, { ...init, host: next });
    }
  }

  /** An operation with a JSON body at `host` (default: the publishable key's region). */
  /** @internal */ post<T>(operation: string, body: unknown, host?: string): Promise<T> {
    return this.send<T>(operation, { host, body });
  }

  /** @internal */ async save(user: User, t: TokenPair, host?: string): Promise<void> {
    const keep = host === undefined && this.session ? { host: this.session.host, host_region: this.session.host_region } : { host };
    this.session = { ...keep, user, refresh_token: t.refresh_token, access_token: t.access_token, expires_at: Date.now() + t.expires_in * 1000, session_id: t.session_id ?? this.session?.session_id };
    await this.storage.set(this.storageKey, JSON.stringify(this.session));
    this.emit();
  }

  /** @internal */ async clear(): Promise<void> {
    const had = this.session !== null;
    this.session = null;
    await this.storage.remove(this.storageKey);
    if (had) this.emit();
  }

  /** @internal */ emit(): void {
    const s = this.state;
    for (const l of this.listeners) l(s);
  }

  get state(): AuthState {
    return this.session ? { status: "signed_in", user: this.session.user } : { status: "signed_out" };
  }

  /** The signed-in user, or null. Await `ready()` first after a page load. */
  get user(): User | null {
    return this.session?.user ?? null;
  }

  /** Resolves once the stored session has been read. */
  ready(): Promise<void> {
    return this.loaded;
  }

  /** Called on sign-in, refresh and sign-out. Returns an unsubscribe function. */
  onChange(listener: (s: AuthState) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** @internal */ async completeSignIn(operation: string, body: unknown, host?: string): Promise<SignInResult> {
    const at = host ?? (await this.entryHost());
    return this.finishSignIn(await this.post<Session | MfaRequired>(operation, body, at), at);
  }

  /** Stores the session a sign-in step answered with, or hands on the second step it asks for. */
  /** @internal */ async finishSignIn(r: Session | MfaRequired, host: string): Promise<SignInResult> {
    if ("status" in r && (r.status === "mfa_required" || r.status === "mfa_setup_required")) {
      this.mfaHosts.set(r.mfa_token, host);
      return { status: r.status, mfaToken: r.mfa_token, ...(Array.isArray(r.factors) ? { factors: r.factors } : {}) };
    }
    const s = r as Session;
    // The session belongs to the user's region (a Google sign-up may be created elsewhere).
    const sessionHost = s.user?.region ? await this.hostOf(s.user.region) : host;
    await this.save(s.user, s, sessionHost);
    return { status: "signed_in", user: s.user };
  }

  /**
   * The application's public configuration: name, region, which sign-in methods are on, the
   * user fields the sign-up form should show (off / optional / required) and the providers.
   */
  getAppConfig(): Promise<AppConfig> {
    this.config ??= this.send<AppConfig>("client.app", {}).catch((e) => {
      this.config = null;
      throw e;
    });
    return this.config;
  }

  /**
   * The visitor's IP country and whether the application lets them sign up / sign in from
   * there (dashboard: Login settings › General › only listed countries + IP check). Use it to
   * explain before the form; the server enforces it anyway (`ip_country_not_allowed`).
   * `country` is null when unknown.
   */
  checkIp(): Promise<{ country: string | null; signUpAllowed: boolean; signInAllowed: boolean; ipCheck: boolean }> {
    return this.send<{ country: string | null; sign_up_allowed: boolean; sign_in_allowed: boolean; ip_check: boolean }>("client.ip", {}).then((r) => ({
      country: r.country,
      signUpAllowed: r.sign_up_allowed,
      signInAllowed: r.sign_in_allowed,
      ipCheck: r.ip_check,
    }));
  }

  /**
   * Is this username or phone number valid and still free in the application (all regions)?
   * Use it while the user types in a sign-up or profile form. Email addresses can't be checked
   * (that would reveal which addresses have accounts).
   */
  checkAvailability(input: { field: "username" | "phone"; value: string }): Promise<{ field: string; value: string; available: boolean }> {
    return this.post("client.check", input);
  }

  /**
   * Always resolves to `{status: "verification_sent"}`, also when the address already has an
   * account. `profile` holds the values of the application's user fields (see `getAppConfig`).
   */
  async signUp(input: { email: string; password: string; country: string; name?: string; profile?: Record<string, unknown> }): Promise<{ status: "verification_sent" }> {
    if (!isValidEmail(input.email)) {
      throw new FoxLoginError({ status: 0, code: "invalid_email", message: "Enter a valid email address.", details: { field: "email" } });
    }
    const phone = input.profile?.phone;
    if (typeof phone === "string" && phone.trim() && !normalizePhone(phone)) {
      throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905321234567.", details: { field: "phone" } });
    }
    // The user is stored in their country's region: send the sign-up to that region's host.
    let host = await this.hostOf(await this.regionForCountry(input.country));
    try {
      await this.post("client.sign_up", input, host);
    } catch (e) {
      if (!(e instanceof FoxLoginError && e.code === "wrong_region" && typeof e.details.host === "string")) throw e;
      host = this.hostOverrides[String(e.details.region ?? "").toUpperCase()] ?? e.details.host;
      await this.post("client.sign_up", input, host);
    }
    this.emailHosts.set(input.email.trim().toLowerCase(), host);
    return { status: "verification_sent" };
  }

  async verifySignUp(input: { email: string; code: string }): Promise<SignInResult> {
    return this.completeSignIn("client.sign_up.verify", input, await this.hostForEmail(input.email));
  }

  /**
   * Password sign-in. `identifier` is the email address, or the username where the
   * application's `sign_in.username` is on (see `getAppConfig`); `{email, password}` works as
   * before. A wrong or unknown username answers like a wrong password (`401 invalid_credentials`).
   */
  async signIn(input: { email: string; password: string } | { identifier: string; password: string }): Promise<SignInResult> {
    if ("identifier" in input && typeof input.identifier === "string") {
      const identifier = input.identifier.trim();
      return this.completeSignIn("client.sign_in", { identifier, password: input.password }, await this.hostForIdentifier(identifier));
    }
    const { email, password } = input as { email: string; password: string };
    return this.completeSignIn("client.sign_in", { email, password }, await this.hostForEmail(email));
  }

  /**
   * Second step when a sign-in returned `mfa_required`: a TOTP or recovery code, or, with
   * `factor: "sms"`, the code `sendMfaSmsCode` sent to the user's phone.
   */
  async verifyMfa(input: { mfaToken: string; code: string; factor?: "totp" | "sms" }): Promise<User> {
    const host = this.mfaHosts.get(input.mfaToken) ?? (await this.entryHost());
    const s = await this.post<Session>("client.sign_in.mfa", { mfa_token: input.mfaToken, code: input.code, ...(input.factor ? { factor: input.factor } : {}) }, host);
    this.mfaHosts.delete(input.mfaToken);
    await this.save(s.user, s, host);
    return s.user;
  }

  /** A 2FA call with the access token, or (during a sign-in) with the setup `mfaToken`. */
  /** @internal */ async mfaCall<T>(operation: string, body: Record<string, unknown>, mfaToken?: string): Promise<T> {
    if (mfaToken) return this.post<T>(operation, { ...body, mfa_token: mfaToken }, this.mfaHosts.get(mfaToken));
    const token = await this.getToken();
    if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
    return this.atAccountHost<T>(operation, { headers: { authorization: `Bearer ${token}` }, body });
  }

  /** Emails a sign-in code. Always resolves to `{status: "code_sent"}`. */
  async sendSignInCode(input: { email: string }): Promise<{ status: "code_sent" }> {
    return this.post("client.sign_in.email_code", input, await this.hostForEmail(input.email));
  }

  /** Signs in with the emailed code (passwordless). */
  async signInWithCode(input: { email: string; code: string }): Promise<SignInResult> {
    return this.completeSignIn("client.sign_in.email_code.verify", input, await this.hostForEmail(input.email));
  }

  /**
   * Emails a password reset code (`code_sent`), or, when the application's
   * `password_reset.method` is `link`, a link to your reset page (`link_sent`). The link is
   * `redirectUrl` (one of the application's redirect URLs; default: the one set in the
   * dashboard) plus `?reset_token=…`; finish with `confirmPasswordResetLink`. Always resolves
   * the same way, whether or not the address has an account.
   */
  async startPasswordReset(input: { email: string; redirectUrl?: string }): Promise<{ status: "code_sent" | "link_sent" }> {
    const body = { email: input.email, ...(input.redirectUrl ? { redirect_url: input.redirectUrl } : {}) };
    return this.post("client.password_reset", body, await this.hostForEmail(input.email));
  }

  /** Is the `reset_token` of a reset link still good? Throws `invalid_reset_token` when not. */
  async checkPasswordResetLink(input: { token: string }): Promise<{ status: "valid" }> {
    return this.post("client.password_reset.link.check", { token: input.token }, await this.hostOfToken(input.token, "prt"));
  }

  /** Sets the new password with the `reset_token` of the link, ends other sessions and signs in. */
  async confirmPasswordResetLink(input: { token: string; password: string }): Promise<SignInResult> {
    return this.completeSignIn("client.password_reset.link.confirm", { token: input.token, password: input.password }, await this.hostOfToken(input.token, "prt"));
  }

  /** Sets the new password with the emailed code, ends all other sessions and signs in. */
  async confirmPasswordReset(input: { email: string; code: string; password: string }): Promise<SignInResult> {
    return this.completeSignIn("client.password_reset.confirm", input, await this.hostForEmail(input.email));
  }

  /**
   * A valid access token, refreshed first when it expires within 60 seconds; null when signed
   * out. Concurrent calls share one refresh (refresh tokens rotate, so two parallel refreshes
   * would end the session).
   */
  async getToken(): Promise<string | null> {
    await this.loaded;
    const s = this.session;
    if (!s) return null;
    if (s.expires_at - Date.now() > 60_000) return s.access_token;
    return this.refresh();
  }

  /** Forces a refresh. Signs out on an invalid refresh token. */
  refresh(): Promise<string | null> {
    this.refreshing ??= this.doRefresh().finally(() => {
      this.refreshing = null;
    });
    return this.refreshing;
  }

  /** @internal */ async doRefresh(): Promise<string | null> {
    await this.loaded;
    const s = this.session;
    if (!s) return null;
    try {
      const t = await this.atAccountHost<TokenPair>("client.token.refresh", { body: { refresh_token: s.refresh_token } });
      await this.save(s.user, t);
      return t.access_token;
    } catch (e) {
      if (e instanceof FoxLoginError && e.status === 401) {
        await this.clear();
        return null;
      }
      throw e;
    }
  }

  /**
   * The signed-in user, fresh from the server, with their profile, `has_password` and
   * `two_factor` (the account's factors, whether the application requires two-factor and
   * whether this session passed it).
   */
  async getProfile(): Promise<User> {
    const token = await this.getToken();
    if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
    const u = await this.atAccountHost<User>("client.profile.get", { headers: { authorization: `Bearer ${token}` } });
    await this.updateStoredUser(u);
    return u;
  }

  /**
   * The signed-in user changes their own details: `name` and the application's user fields
   * marked "user can edit". `null` (or "") removes a value unless the field is required.
   * Errors: field_not_editable, missing_field, invalid_field, field_taken (see `details.field`).
   */
  async updateProfile(input: { name?: string | null; profile?: Record<string, unknown> }): Promise<User> {
    const token = await this.getToken();
    if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
    const u = await this.atAccountHost<User>("client.profile.update", { headers: { authorization: `Bearer ${token}` }, body: input });
    await this.updateStoredUser(u);
    return u;
  }

  /** @internal */ async updateStoredUser(u: User): Promise<void> {
    if (!this.session) return;
    this.session = { ...this.session, user: u };
    await this.storage.set(this.storageKey, JSON.stringify(this.session));
    this.emit();
  }

  /** Host of the region a token names (`prt_tr_…`, `fit_eu_…`); the entry host otherwise. */
  /** @internal */ async hostOfToken(token: string, prefix: string): Promise<string> {
    const region = regionOfToken(token, prefix);
    return region ? this.hostOf(region) : this.entryHost();
  }

  /** A call with the signed-in user's access token, at the host of the user's region. */
  /** @internal */ async authed<T>(operation: string, body?: unknown, params?: Record<string, string>): Promise<T> {
    const token = await this.getToken();
    if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
    return this.atAccountHost<T>(operation, { headers: { authorization: `Bearer ${token}` }, body, params });
  }

  /**
   * The signed-in user changes their password. `currentPassword` is needed when the account
   * has one (`current_password_required`; a wrong one is `invalid_credentials`). An account
   * without a password sets its first one after fresh proof (`reauthentication_required`:
   * call `stepUp`, then repeat). Every other session of the user ends (`sessionsRevoked`);
   * this one stays. After too many wrong tries the server ends this session too
   * (`invalid_token`) and the SDK signs out locally.
   */
  async changePassword(input: { currentPassword?: string; newPassword: string }): Promise<{ sessionsRevoked: number }> {
    const body = { ...(input.currentPassword !== undefined ? { current_password: input.currentPassword } : {}), new_password: input.newPassword };
    try {
      const r = await this.authed<{ sessions_revoked?: number }>("client.password.change", body);
      return { sessionsRevoked: r.sessions_revoked ?? 0 };
    } catch (e) {
      if (e instanceof FoxLoginError && e.status === 401 && e.code === "invalid_token") await this.clear();
      throw e;
    }
  }

  /** The signed-in user's open sessions, newest first; `current` marks this one. */
  async listSessions(): Promise<OwnSession[]> {
    return (await this.authed<{ data: OwnSession[] }>("client.sessions.list")).data;
  }

  /**
   * Ends one of the signed-in user's sessions (`not_found` for an id that is not theirs or
   * already ended). Ending the session this client uses signs out locally too.
   */
  async revokeSession(input: { id: string }): Promise<void> {
    await this.authed<void>("client.sessions.revoke", undefined, { session_id: input.id });
    if (this.session?.session_id === input.id) await this.clear();
  }

  /** Ends every other session of the signed-in user; this one stays. */
  async revokeOtherSessions(): Promise<{ revoked: number }> {
    const r = await this.authed<{ revoked?: number }>("client.sessions.revoke_others");
    return { revoked: r.revoked ?? 0 };
  }

  /** A client call that follows one `409 wrong_region` to the host the server names. */
  /** @internal */ async postFollowingRegion<T>(operation: string, body: unknown, host: string): Promise<{ r: T; host: string }> {
    try {
      return { r: await this.post<T>(operation, body, host), host };
    } catch (e) {
      if (!(e instanceof FoxLoginError && e.code === "wrong_region" && typeof e.details.host === "string")) throw e;
      const next = this.hostOverrides[String(e.details.region ?? "").toUpperCase()] ?? e.details.host.replace(/\/$/, "");
      return { r: await this.post<T>(operation, body, next), host: next };
    }
  }

  /**
   * Sign-up in steps (email, code, password), step 1: emails a six-digit code. No user exists
   * yet. Always resolves to `{status: "verification_sent"}`. `signUp` keeps working; use either.
   */
  async startSignUp(input: { email: string; country: string }): Promise<{ status: "verification_sent" }> {
    if (!isValidEmail(input.email)) {
      throw new FoxLoginError({ status: 0, code: "invalid_email", message: "Enter a valid email address.", details: { field: "email" } });
    }
    const first = await this.hostOf(await this.regionForCountry(input.country));
    const { host } = await this.postFollowingRegion("client.sign_up.start", { email: input.email, country: input.country }, first);
    this.emailHosts.set(input.email.trim().toLowerCase(), host);
    return { status: "verification_sent" };
  }

  /** Step 2 (optional): is the code right? Does not use it up. Throws `invalid_code` when not. */
  async checkSignUpCode(input: { email: string; code: string }): Promise<{ status: "code_valid" }> {
    return this.post("client.sign_up.code", input, await this.hostForEmail(input.email));
  }

  /**
   * Step 3: the code, the password and the profile create the user and sign them in. A
   * rejected password or field does not use the code up: correct it and send again.
   */
  async completeSignUp(input: { email: string; code: string; password: string; name?: string; profile?: Record<string, unknown> }): Promise<SignInResult> {
    return this.completeSignIn("client.sign_up.complete", input, await this.hostForEmail(input.email));
  }

  /** Ends the session on the server and locally. */
  async signOut(): Promise<void> {
    await this.loaded;
    const s = this.session;
    const host = await this.sessionHost();
    await this.clear();
    if (s) {
      try {
        await this.post<void>("client.sign_out", { refresh_token: s.refresh_token }, host);
      } catch {
        // Already signed out locally; the server session expires on its own.
      }
    }
  }
}
