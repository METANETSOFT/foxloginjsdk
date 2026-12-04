import { FoxLoginError, request } from "./errors.js";
import type { GoogleProfileRequired, MfaRequired, Session, SignInResult, TokenPair, User } from "./types.js";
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
  /** Override the entry region host (tests, self-hosting). */
  baseUrl?: string;
  /** Override region hosts, e.g. `{ EU: "http://localhost:8081", TR: "http://localhost:8082" }`. */
  regionHosts?: Record<string, string>;
  storage?: SessionStorage;
  fetch?: typeof fetch;
}

export type AuthState = { status: "signed_in"; user: User } | { status: "signed_out" };

interface Stored {
  /** Host of the user's region: refresh, sign-out, MFA and profile calls go there. */
  host?: string;
  user: User;
  refresh_token: string;
  access_token: string;
  expires_at: number;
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
const STATE_KEY = "foxlogin:google_state";

function randomState(): string {
  const b = new Uint8Array(16);
  globalThis.crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export interface FieldRule { mode: "off" | "optional" | "required"; editable: boolean }
export interface AppConfig {
  id: string;
  name: string;
  region: string;
  sign_in: { password: boolean; email_code: boolean };
  providers: { google: { enabled: boolean } };
  user_fields: {
    fields: Record<string, FieldRule>;
    custom: { key: string; label: string; type: "text" | "number" | "date" | "boolean" | "select" | "url"; mode: FieldRule["mode"]; editable: boolean; options?: string[] }[];
  };
  country_restriction: { mode: "all" | "only_listed"; countries: string[] };
  /** Users live in their country's region: hosts per region and the country → region map. */
  regions?: { hosts: Record<string, string>; countries: Record<string, string>; default: string };
}

export class FoxLogin {
  readonly baseUrl: string;
  private readonly key: string;
  private readonly storage: SessionStorage;
  private readonly fetchImpl: typeof fetch;
  private readonly storageKey: string;
  private session: Stored | null = null;
  private loaded: Promise<void>;
  private refreshing: Promise<string | null> | null = null;
  private listeners = new Set<(s: AuthState) => void>();
  private readonly hostOverrides: Record<string, string>;
  private config: Promise<AppConfig> | null = null;
  /** Email → host of its region (from sign-up or `locate`), so codes are checked where they were sent. */
  private emailHosts = new Map<string, string>();
  private mfaHosts = new Map<string, string>();

  constructor(opts: FoxLoginOptions) {
    this.key = opts.publishableKey;
    this.baseUrl = (opts.baseUrl ?? `https://${regionFromPublishableKey(opts.publishableKey)}.auth.foxlogin.app`).replace(/\/$/, "");
    this.storage = opts.storage ?? memoryStorage();
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.storageKey = `foxlogin:${opts.publishableKey.slice(0, 24)}`;
    this.hostOverrides = Object.fromEntries(Object.entries(opts.regionHosts ?? {}).map(([k, v]) => [k.toUpperCase(), v.replace(/\/$/, "")]));
    this.loaded = this.load();
  }

  private async load(): Promise<void> {
    const raw = await this.storage.get(this.storageKey);
    if (raw) {
      try {
        this.session = JSON.parse(raw) as Stored;
      } catch {
        await this.storage.remove(this.storageKey);
      }
    }
  }

  /** Host of a region: an override, the application's map, or `https://<region>.auth.foxlogin.app`. */
  private async hostOf(region: string): Promise<string> {
    const r = region.toUpperCase();
    if (this.hostOverrides[r]) return this.hostOverrides[r];
    const cfg = await this.getAppConfig().catch(() => null);
    return cfg?.regions?.hosts?.[r] ?? `https://${r.toLowerCase()}.auth.foxlogin.app`;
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
  private async hostForPhone(phone: string): Promise<string> {
    const k = `phone:${normalizePhone(phone) ?? phone.trim()}`;
    const known = this.emailHosts.get(k);
    if (known) return known;
    let r: { region: string; host: string };
    try {
      r = await this.post<{ region: string; host: string }>("/v1/client/locate", { phone });
    } catch (e) {
      if (e instanceof FoxLoginError && (e.code === "rate_limited" || e.code === "invalid_publishable_key")) throw e;
      return this.baseUrl;
    }
    const host = this.hostOverrides[r.region.toUpperCase()] ?? r.host.replace(/\/$/, "");
    this.emailHosts.set(k, host);
    return host;
  }

  private async hostForEmail(email: string): Promise<string> {
    const k = email.trim().toLowerCase();
    const known = this.emailHosts.get(k);
    if (known) return known;
    let r: { region: string; host: string };
    try {
      r = await this.post<{ region: string; host: string }>("/v1/client/locate", { email });
    } catch (e) {
      if (e instanceof FoxLoginError && (e.code === "rate_limited" || e.code === "invalid_publishable_key")) throw e;
      return this.baseUrl; // older servers: single region
    }
    const host = this.hostOverrides[r.region.toUpperCase()] ?? r.host.replace(/\/$/, "");
    this.emailHosts.set(k, host);
    return host;
  }

  private async sessionHost(): Promise<string> {
    const s = this.session;
    if (!s) return this.baseUrl;
    return s.host ?? (await this.hostOf(s.user.region));
  }

  private post<T>(path: string, body: unknown, host: string = this.baseUrl): Promise<T> {
    return request<T>(this.fetchImpl, `${host}${path}`, {
      method: "POST",
      headers: { "x-fox-publishable-key": this.key },
      body,
    });
  }

  private async save(user: User, t: TokenPair, host?: string): Promise<void> {
    this.session = { host: host ?? this.session?.host, user, refresh_token: t.refresh_token, access_token: t.access_token, expires_at: Date.now() + t.expires_in * 1000 };
    await this.storage.set(this.storageKey, JSON.stringify(this.session));
    this.emit();
  }

  private async clear(): Promise<void> {
    const had = this.session !== null;
    this.session = null;
    await this.storage.remove(this.storageKey);
    if (had) this.emit();
  }

  private emit(): void {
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

  private async completeSignIn(path: string, body: unknown, host: string = this.baseUrl): Promise<SignInResult> {
    const r = await this.post<Session | MfaRequired>(path, body, host);
    if ("status" in r && (r.status === "mfa_required" || r.status === "mfa_setup_required")) {
      this.mfaHosts.set(r.mfa_token, host);
      return { status: r.status, mfaToken: r.mfa_token };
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
    this.config ??= request<AppConfig>(this.fetchImpl, `${this.baseUrl}/v1/client/app`, { method: "GET", headers: { "x-fox-publishable-key": this.key } }).catch((e) => {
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
    return request<{ country: string | null; sign_up_allowed: boolean; sign_in_allowed: boolean; ip_check: boolean }>(this.fetchImpl, `${this.baseUrl}/v1/client/ip`, { method: "GET", headers: { "x-fox-publishable-key": this.key } }).then((r) => ({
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
    return this.post("/v1/client/check", input);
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
      await this.post("/v1/client/sign_up", input, host);
    } catch (e) {
      if (!(e instanceof FoxLoginError && e.code === "wrong_region" && typeof e.details.host === "string")) throw e;
      host = this.hostOverrides[String(e.details.region ?? "").toUpperCase()] ?? e.details.host;
      await this.post("/v1/client/sign_up", input, host);
    }
    this.emailHosts.set(input.email.trim().toLowerCase(), host);
    return { status: "verification_sent" };
  }

  async verifySignUp(input: { email: string; code: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/sign_up/verify", input, await this.hostForEmail(input.email));
  }

  async signIn(input: { email: string; password: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/sign_in", input, await this.hostForEmail(input.email));
  }

  /** Second step when a sign-in returned `mfa_required`: a TOTP or recovery code. */
  async verifyMfa(input: { mfaToken: string; code: string }): Promise<User> {
    const host = this.mfaHosts.get(input.mfaToken) ?? this.baseUrl;
    const s = await this.post<Session>("/v1/client/sign_in/mfa", { mfa_token: input.mfaToken, code: input.code }, host);
    this.mfaHosts.delete(input.mfaToken);
    await this.save(s.user, s, host);
    return s.user;
  }

  /**
   * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
   * For the signed-in user, or with `mfaToken` from `mfa_setup_required` during a sign-in in an
   * application that requires 2FA. Not active until `enableTotp`.
   */
  async setupTotp(input: { mfaToken?: string } = {}): Promise<{ secret: string; otpauthUrl: string }> {
    const r = await this.mfaCall<{ secret: string; otpauth_url: string }>("/v1/client/mfa/totp/setup", {}, input.mfaToken);
    return { secret: r.secret, otpauthUrl: r.otpauth_url };
  }

  /**
   * Turns 2FA on with the first code from the authenticator app. Returns the one-time recovery
   * codes (empty when the application turned them off) — show them once. With `mfaToken` the
   * waiting sign-in finishes too and `user` is the signed-in user.
   */
  async enableTotp(input: { code: string; mfaToken?: string }): Promise<{ recoveryCodes: string[]; user: User | null }> {
    const r = await this.mfaCall<{ recovery_codes: string[] } & Partial<Session>>("/v1/client/mfa/totp/enable", { code: input.code }, input.mfaToken);
    let user: User | null = null;
    if (input.mfaToken && r.user && r.access_token) {
      const host = this.mfaHosts.get(input.mfaToken) ?? this.baseUrl;
      this.mfaHosts.delete(input.mfaToken);
      await this.save(r.user, r as Session, host);
      user = r.user;
    }
    return { recoveryCodes: r.recovery_codes ?? [], user };
  }

  /** Turns 2FA off for the signed-in user; needs a current code (or a recovery code). */
  async disableTotp(input: { code: string }): Promise<void> {
    await this.mfaCall<void>("/v1/client/mfa/totp/disable", { code: input.code });
  }

  /** A 2FA call with the access token, or (during a sign-in) with the setup `mfaToken`. */
  private async mfaCall<T>(path: string, body: Record<string, unknown>, mfaToken?: string): Promise<T> {
    if (mfaToken) return this.post<T>(path, { ...body, mfa_token: mfaToken }, this.mfaHosts.get(mfaToken) ?? this.baseUrl);
    const token = await this.getToken();
    if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
    return request<T>(this.fetchImpl, `${await this.sessionHost()}${path}`, { method: "POST", headers: { "x-fox-publishable-key": this.key, authorization: `Bearer ${token}` }, body });
  }

  /**
   * SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
   * format, e.g. "+905321234567"). Always resolves to `{status: "code_sent"}`, also when no
   * account has the number. Needs SMS sign-in turned on for the application.
   */
  async sendSmsCode(input: { phone: string }): Promise<{ status: "code_sent" }> {
    const phone = normalizePhone(input.phone);
    if (!phone) throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905321234567.", details: { field: "phone" } });
    return this.post("/v1/client/sign_in/sms", { phone }, await this.hostForPhone(phone));
  }

  /** SMS sign-in, step 2: the code from the SMS signs the user in (or asks for 2FA). */
  async signInWithSms(input: { phone: string; code: string }): Promise<SignInResult> {
    const phone = normalizePhone(input.phone) ?? input.phone;
    return this.completeSignIn("/v1/client/sign_in/sms/verify", { phone, code: input.code }, await this.hostForPhone(phone));
  }

  /** Emails a sign-in code. Always resolves to `{status: "code_sent"}`. */
  async sendSignInCode(input: { email: string }): Promise<{ status: "code_sent" }> {
    return this.post("/v1/client/sign_in/email_code", input, await this.hostForEmail(input.email));
  }

  /** Signs in with the emailed code (passwordless). */
  async signInWithCode(input: { email: string; code: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/sign_in/email_code/verify", input, await this.hostForEmail(input.email));
  }

  /** Emails a password reset code. Always resolves to `{status: "code_sent"}`. */
  async startPasswordReset(input: { email: string }): Promise<{ status: "code_sent" }> {
    return this.post("/v1/client/password_reset", input, await this.hostForEmail(input.email));
  }

  /** Sets the new password with the emailed code, ends all other sessions and signs in. */
  async confirmPasswordReset(input: { email: string; code: string; password: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/password_reset/confirm", input, await this.hostForEmail(input.email));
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

  private async doRefresh(): Promise<string | null> {
    await this.loaded;
    const s = this.session;
    if (!s) return null;
    try {
      const t = await this.post<TokenPair>("/v1/client/token", { refresh_token: s.refresh_token }, await this.sessionHost());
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
   * The URL that starts Google sign-in. `redirectUri` must be one of the application's
   * redirect URLs. Fox Login picks the Google app itself (its own, or the application's own
   * when set up in the dashboard), so this URL is the same in both modes.
   */
  googleSignInUrl(input: { redirectUri: string; state?: string; country?: string }): string {
    const q = new URLSearchParams({ publishable_key: this.key, redirect_uri: input.redirectUri });
    if (input.state) q.set("state", input.state);
    if (input.country) q.set("country", input.country);
    return `${this.baseUrl}/v1/oauth/google/start?${q}`;
  }

  /**
   * Browser: sends the user to Google. A random `state` is kept in sessionStorage and checked
   * by `handleRedirect` when the browser comes back to `redirectUri`.
   */
  signInWithGoogle(input: { redirectUri: string; country?: string }): void {
    const state = randomState();
    try {
      globalThis.sessionStorage?.setItem(STATE_KEY, state);
    } catch {
      /* storage blocked: the state check is skipped */
    }
    globalThis.location.assign(this.googleSignInUrl({ ...input, state }));
  }

  /**
   * Call on the page Google sign-in returns to (with its URL, by default `location.href`).
   * Resolves to `null` when the URL is not a Fox Login return; otherwise signs in
   * (`signed_in` / `mfa_required` / `mfa_setup_required`), or, for a new user, asks first:
   * `country_required` (the country) or `profile_required` (the application's required fields
   * in `fields`, plus the country when `country` is null). Then call `completeGoogleSignUp`.
   * Throws `FoxLoginError` with the code from `fox_error` when the sign-in did not finish.
   */
  async handleRedirect(url: string = globalThis.location?.href ?? ""): Promise<SignInResult | { status: "country_required"; ticket: string } | GoogleProfileRequired | null> {
    const u = new URL(url);
    const q = u.searchParams;
    if (!q.has("fox_code") && !q.has("fox_status") && !q.has("fox_error")) return null;
    let expected: string | null = null;
    try {
      expected = globalThis.sessionStorage?.getItem(STATE_KEY) ?? null;
      globalThis.sessionStorage?.removeItem(STATE_KEY);
    } catch {
      expected = null;
    }
    if (expected && q.get("state") !== expected) {
      throw new FoxLoginError({ status: 400, code: "invalid_state", message: "The sign-in did not start in this browser. Start again.", retryable: false });
    }
    const err = q.get("fox_error");
    if (err) throw new FoxLoginError({ status: 400, code: err, message: `Google sign-in did not finish (${err}).`, retryable: err !== "access_denied" });
    if (q.get("fox_status") === "country_required") return { status: "country_required", ticket: q.get("fox_ticket") ?? "" };
    if (q.get("fox_status") === "profile_required") {
      return { status: "profile_required", ticket: q.get("fox_ticket") ?? "", fields: (q.get("fox_fields") ?? "").split(",").filter(Boolean), country: q.get("fox_country") };
    }
    // The code was issued by the user's region (`fox_region`), which may not be the entry one.
    const region = q.get("fox_region");
    return this.completeSignIn("/v1/client/oauth/token", { code: q.get("fox_code") }, region ? await this.hostOf(region) : this.baseUrl);
  }

  /**
   * New Google user: creates the account and signs in. `country` is needed unless the redirect
   * carried one; `profile` holds the required fields from `profile_required` (and optional
   * ones). Field errors (`missing_field`, `invalid_field`, `field_taken`) can be fixed and sent
   * again with the same ticket.
   */
  async completeGoogleSignUp(input: { ticket: string; country?: string; profile?: Record<string, unknown> }): Promise<SignInResult> {
    const phone = input.profile?.phone;
    if (typeof phone === "string" && phone.trim() && !normalizePhone(phone)) {
      throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905321234567.", details: { field: "phone" } });
    }
    return this.completeSignIn("/v1/client/oauth/complete", input);
  }

  /** The signed-in user, fresh from the server, with their profile. */
  async getProfile(): Promise<User> {
    const token = await this.getToken();
    if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
    const u = await request<User>(this.fetchImpl, `${await this.sessionHost()}/v1/client/profile`, { method: "GET", headers: { authorization: `Bearer ${token}` } });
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
    const u = await request<User>(this.fetchImpl, `${await this.sessionHost()}/v1/client/profile`, { method: "PATCH", headers: { authorization: `Bearer ${token}` }, body: input });
    await this.updateStoredUser(u);
    return u;
  }

  private async updateStoredUser(u: User): Promise<void> {
    if (!this.session) return;
    this.session = { ...this.session, user: u };
    await this.storage.set(this.storageKey, JSON.stringify(this.session));
    this.emit();
  }

  /** Ends the session on the server and locally. */
  async signOut(): Promise<void> {
    await this.loaded;
    const s = this.session;
    const host = await this.sessionHost();
    await this.clear();
    if (s) {
      try {
        await this.post<void>("/v1/client/sign_out", { refresh_token: s.refresh_token }, host);
      } catch {
        // Already signed out locally; the server session expires on its own.
      }
    }
  }
}
