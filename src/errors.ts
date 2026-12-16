/** Every failed call throws this. `code` is stable and meant for programs; `message` is for people. */
export class FoxLoginError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly retryAfter: number | null;
  readonly region: string | null;
  readonly details: Record<string, unknown>;

  constructor(init: {
    status: number;
    code: string;
    message: string;
    retryable?: boolean;
    retryAfter?: number | null;
    region?: string | null;
    details?: Record<string, unknown>;
  }) {
    super(init.message);
    this.name = "FoxLoginError";
    this.status = init.status;
    this.code = init.code;
    this.retryable = init.retryable ?? false;
    this.retryAfter = init.retryAfter ?? null;
    this.region = init.region ?? null;
    this.details = init.details ?? {};
  }
}

/**
 * Stable `FoxLoginError.code` values of the sign-in identifier contract (flexible identifiers),
 * so programs compare against a constant instead of a string literal.
 */
export const ErrorCodes = {
  /** 403: adding, changing or removing an identifier needs a strong factor (TOTP, passkey, recovery codes); `details.factors`. */
  strongFactorRequired: "strong_factor_required",
  /** 410: the link was sent to a value the account no longer has (or the user is gone). Ask for a new one. */
  linkStale: "link_stale",
  /** 403: a restricted (requirements) token was used where a full session is needed; `details.requirements`. */
  requirementsPending: "requirements_pending",
  /** 409: another account holds the value (also while it is pending or quarantined). */
  identifierTaken: "identifier_taken",
  /**
   * 409 (Management API `users.update`): email, phone and username are changed with
   * `users.identifiers`, not a user update; `details.field`. Owners need no codes and no 2FA.
   */
  identifierChangeRequired: "identifier_change_required",
  /**
   * 409 (end-user `updateProfile`): email, phone and username are changed with the identifier
   * change flow (`startIdentifierChange`), which needs a strong factor and then a code sent to
   * the new value. `details.field` (`email` | `phone` | `username`), `details.factors` (the
   * strong factors the account has; empty means set one up first), `details.steps`
   * (`["factor", "new_code"]`).
   */
  identifierChange2faRequired: "identifier_change_2fa_required",
  /** 409: the account's last identifier cannot be removed. */
  lastIdentifier: "last_identifier",
  /** 409: the last value of a kind the application requires cannot be removed. */
  requiredIdentifier: "required_identifier",
  /** 423: identifier changes are frozen after a dispute until the owner unfreezes the account. */
  identifiersFrozen: "identifiers_frozen",
  /** 400: sign-up bodies no longer take `labels`; your backend sets them with the secret key. */
  labelsNotAllowed: "labels_not_allowed",
  /** 400: no identifier was given (or none of an enabled kind); `details.identifiers`. */
  missingIdentifier: "missing_identifier",
  /** 402: a Pro feature (several values of a kind) on the Free plan. */
  planLimit: "plan_limit",
  /** 422: a custom field is deleted only after it has been off for 30 days. */
  customFieldNotDeletable: "custom_field_not_deletable",
  invalidPhone: "invalid_phone",
  invalidUsername: "invalid_username",
  /** 422: the username is reserved (`admin`, `support`, digits only, ...); `details.field` is `username`. */
  usernameReserved: "username_reserved",
  /** 409: the provider account is already linked to another user of the application. */
  socialAccountInUse: "social_account_in_use",
  /** 409: the social account is the account's only way to sign in, so it cannot be unlinked. */
  lastSignInMethod: "last_sign_in_method",
  /** 422: Apple sign-in of this application works only in its iOS app (no web redirect). */
  appleNativeOnly: "apple_native_only",
  /** Not an error but a status: the provider did not verify the email; prove it with a code (`startSocialEmailCode`). */
  emailCodeRequired: "email_code_required",
} as const;

export type ErrorCode = (typeof ErrorCodes)[keyof typeof ErrorCodes];

/**
 * The refusals a screen usually has its own text for, with their facts read from the error:
 *
 * - `sign_ups_paused` (403): the application takes no new users right now.
 * - `reauthentication_required` (403): call `stepUp` (with a second-factor code when
 *   `secondFactor`), then repeat the call within `maxAgeSeconds`.
 * - `second_factor_not_passed` (403): the account has a second factor and this session did
 *   not pass it; sign in again with it.
 * - `mfa_locked`, `too_many_wrong_codes` (429): too many wrong codes; wait `retryAfter` seconds.
 * - `sms_limit_reached` (429): no more SMS codes today; `retryAfter` seconds to the next day.
 * - `strong_factor_required` (403): turn on an authenticator app or add a passkey first;
 *   `factors` lists the ones that count.
 * - `requirements_pending` (403): the sign-in still owes `requirements`; finish them first.
 * - `identifiers_frozen` (423): identifier changes are frozen after a dispute.
 * - `link_stale` (410): the link no longer fits the account; ask for a new one.
 */
export type FoxRefusal =
  | { code: "sign_ups_paused" }
  | { code: "reauthentication_required"; maxAgeSeconds: number; secondFactor: boolean }
  | { code: "second_factor_not_passed" }
  | { code: "mfa_locked"; retryAfter: number | null }
  | { code: "too_many_wrong_codes"; retryAfter: number | null }
  | { code: "sms_limit_reached"; retryAfter: number | null }
  | { code: "strong_factor_required"; factors: string[] }
  | { code: "requirements_pending"; requirements: string[] }
  | { code: "identifiers_frozen" }
  | { code: "link_stale" };

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** The `FoxRefusal` a caught value stands for; null for every other error (and non-errors). */
export function refusalOf(e: unknown): FoxRefusal | null {
  if (!(e instanceof FoxLoginError)) return null;
  switch (e.code) {
    case "sign_ups_paused":
    case "second_factor_not_passed":
    case "identifiers_frozen":
    case "link_stale":
      return { code: e.code };
    case "strong_factor_required":
      return { code: e.code, factors: strings(e.details.factors) };
    case "requirements_pending":
      return { code: e.code, requirements: strings(e.details.requirements) };
    case "reauthentication_required": {
      const max = e.details.max_age_seconds;
      return { code: e.code, maxAgeSeconds: typeof max === "number" ? max : 600, secondFactor: e.details.second_factor === true };
    }
    case "mfa_locked":
    case "too_many_wrong_codes":
    case "sms_limit_reached":
      return { code: e.code, retryAfter: e.retryAfter !== null && Number.isFinite(e.retryAfter) ? e.retryAfter : null };
    default:
      return null;
  }
}

type Fetch = typeof fetch;

/** JSON request helper shared by the client and the management API. */
export async function request<T>(
  fetchImpl: Fetch,
  url: string,
  init: { method: string; headers: Record<string, string>; body?: unknown },
): Promise<T> {
  let res: Response;
  try {
    res = await fetchImpl(url, {
      method: init.method,
      headers: { accept: "application/json", ...(init.body !== undefined ? { "content-type": "application/json" } : {}), ...init.headers },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    });
  } catch (cause) {
    throw new FoxLoginError({ status: 0, code: "network_error", message: `Could not reach Fox Login: ${String(cause)}`, retryable: true });
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let body: any = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  if (!res.ok) {
    const e = body?.error ?? {};
    const retryAfterHeader = res.headers.get("retry-after");
    throw new FoxLoginError({
      status: res.status,
      code: typeof e.code === "string" ? e.code : "http_error",
      message: typeof e.message === "string" ? e.message : `HTTP ${res.status}`,
      retryable: Boolean(e.retryable) || res.status === 429 || res.status >= 500,
      retryAfter: retryAfterHeader ? Number(retryAfterHeader) : null,
      region: typeof e.region === "string" ? e.region : null,
      details: e.details && typeof e.details === "object" ? e.details : {},
    });
  }
  return body as T;
}
