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
 * The refusals a screen usually has its own text for, with their facts read from the error:
 *
 * - `sign_ups_paused` (403): the application takes no new users right now.
 * - `reauthentication_required` (403): call `stepUp` (with a second-factor code when
 *   `secondFactor`), then repeat the call within `maxAgeSeconds`.
 * - `second_factor_not_passed` (403): the account has a second factor and this session did
 *   not pass it; sign in again with it.
 * - `mfa_locked`, `too_many_wrong_codes` (429): too many wrong codes; wait `retryAfter` seconds.
 * - `sms_limit_reached` (429): no more SMS codes today; `retryAfter` seconds to the next day.
 */
export type FoxRefusal =
  | { code: "sign_ups_paused" }
  | { code: "reauthentication_required"; maxAgeSeconds: number; secondFactor: boolean }
  | { code: "second_factor_not_passed" }
  | { code: "mfa_locked"; retryAfter: number | null }
  | { code: "too_many_wrong_codes"; retryAfter: number | null }
  | { code: "sms_limit_reached"; retryAfter: number | null };

/** The `FoxRefusal` a caught value stands for; null for every other error (and non-errors). */
export function refusalOf(e: unknown): FoxRefusal | null {
  if (!(e instanceof FoxLoginError)) return null;
  switch (e.code) {
    case "sign_ups_paused":
    case "second_factor_not_passed":
      return { code: e.code };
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
