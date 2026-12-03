import { FoxLoginError, request } from "./errors.js";
import type { MfaRequired, Session, SignInResult, TokenPair, User } from "./types.js";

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
  /** Override the region host (tests, self-hosting). */
  baseUrl?: string;
  storage?: SessionStorage;
  fetch?: typeof fetch;
}

export type AuthState = { status: "signed_in"; user: User } | { status: "signed_out" };

interface Stored {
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

  constructor(opts: FoxLoginOptions) {
    this.key = opts.publishableKey;
    this.baseUrl = (opts.baseUrl ?? `https://${regionFromPublishableKey(opts.publishableKey)}.auth.foxlogin.app`).replace(/\/$/, "");
    this.storage = opts.storage ?? memoryStorage();
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.storageKey = `foxlogin:${opts.publishableKey.slice(0, 24)}`;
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

  private post<T>(path: string, body: unknown): Promise<T> {
    return request<T>(this.fetchImpl, `${this.baseUrl}${path}`, {
      method: "POST",
      headers: { "x-fox-publishable-key": this.key },
      body,
    });
  }

  private async save(user: User, t: TokenPair): Promise<void> {
    this.session = { user, refresh_token: t.refresh_token, access_token: t.access_token, expires_at: Date.now() + t.expires_in * 1000 };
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

  private async completeSignIn(path: string, body: unknown): Promise<SignInResult> {
    const r = await this.post<Session | MfaRequired>(path, body);
    if ("status" in r && r.status === "mfa_required") {
      return { status: "mfa_required", mfaToken: r.mfa_token };
    }
    const s = r as Session;
    await this.save(s.user, s);
    return { status: "signed_in", user: s.user };
  }

  /**
   * The application's public configuration: name, region, which sign-in methods are on, the
   * user fields the sign-up form should show (off / optional / required) and the providers.
   */
  getAppConfig(): Promise<AppConfig> {
    return request<AppConfig>(this.fetchImpl, `${this.baseUrl}/v1/client/app`, { method: "GET", headers: { "x-fox-publishable-key": this.key } });
  }

  /**
   * Always resolves to `{status: "verification_sent"}`, also when the address already has an
   * account. `profile` holds the values of the application's user fields (see `getAppConfig`).
   */
  signUp(input: { email: string; password: string; country: string; name?: string; profile?: Record<string, unknown> }): Promise<{ status: "verification_sent" }> {
    return this.post("/v1/client/sign_up", input);
  }

  verifySignUp(input: { email: string; code: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/sign_up/verify", input);
  }

  signIn(input: { email: string; password: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/sign_in", input);
  }

  /** Second step when a sign-in returned `mfa_required`: a TOTP or recovery code. */
  async verifyMfa(input: { mfaToken: string; code: string }): Promise<User> {
    const s = await this.post<Session>("/v1/client/sign_in/mfa", { mfa_token: input.mfaToken, code: input.code });
    await this.save(s.user, s);
    return s.user;
  }

  /** Emails a sign-in code. Always resolves to `{status: "code_sent"}`. */
  sendSignInCode(input: { email: string }): Promise<{ status: "code_sent" }> {
    return this.post("/v1/client/sign_in/email_code", input);
  }

  /** Signs in with the emailed code (passwordless). */
  signInWithCode(input: { email: string; code: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/sign_in/email_code/verify", input);
  }

  /** Emails a password reset code. Always resolves to `{status: "code_sent"}`. */
  startPasswordReset(input: { email: string }): Promise<{ status: "code_sent" }> {
    return this.post("/v1/client/password_reset", input);
  }

  /** Sets the new password with the emailed code, ends all other sessions and signs in. */
  confirmPasswordReset(input: { email: string; code: string; password: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/password_reset/confirm", input);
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
      const t = await this.post<TokenPair>("/v1/client/token", { refresh_token: s.refresh_token });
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
   * (`signed_in` / `mfa_required`), or asks for the user's country first
   * (`country_required` + `ticket`, then call `completeGoogleSignUp`). Throws `FoxLoginError`
   * with the code from `fox_error` when the sign-in did not finish.
   */
  async handleRedirect(url: string = globalThis.location?.href ?? ""): Promise<SignInResult | { status: "country_required"; ticket: string } | null> {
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
    return this.completeSignIn("/v1/client/oauth/token", { code: q.get("fox_code") });
  }

  /** New Google user: creates the account in the chosen country and signs in. */
  completeGoogleSignUp(input: { ticket: string; country: string }): Promise<SignInResult> {
    return this.completeSignIn("/v1/client/oauth/complete", input);
  }

  /** The signed-in user, fresh from the server, with their profile. */
  async getProfile(): Promise<User> {
    const token = await this.getToken();
    if (!token) throw new FoxLoginError({ status: 401, code: "signed_out", message: "Sign in first.", retryable: false });
    const u = await request<User>(this.fetchImpl, `${this.baseUrl}/v1/client/profile`, { method: "GET", headers: { authorization: `Bearer ${token}` } });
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
    const u = await request<User>(this.fetchImpl, `${this.baseUrl}/v1/client/profile`, { method: "PATCH", headers: { authorization: `Bearer ${token}` }, body: input });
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
    await this.clear();
    if (s) {
      try {
        await this.post<void>("/v1/client/sign_out", { refresh_token: s.refresh_token });
      } catch {
        // Already signed out locally; the server session expires on its own.
      }
    }
  }
}
