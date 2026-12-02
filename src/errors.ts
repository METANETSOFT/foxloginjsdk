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
