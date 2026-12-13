"use client";
// foxlogin/next/client: the React bindings (foxlogin/react) for the client side of a Next.js
// application, plus <FoxLoginSessionSync>, which keeps the httpOnly session cookie read by
// `auth()` from foxlogin/next in step with the client.
import { createElement, Fragment, useEffect, useRef, type ReactNode } from "react";
import { useFoxLogin } from "./react.js";

export * from "./react.js";

export interface SessionSyncOptions {
  /** The route of `sessionRoute()` from foxlogin/next. Default `/api/foxlogin/session`. */
  endpoint?: string;
  /**
   * Called when the server now sees another user or none, e.g. `() => router.refresh()` so
   * Server Components render again with the new session.
   */
  onChange?: (signedIn: boolean) => void;
}

/** The `exp` of a JWT (not verified; only to schedule the next update), or null. */
function expOf(token: string): number | null {
  try {
    const p = token.split(".")[1] ?? "";
    const exp = (JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/"))) as { exp?: unknown }).exp;
    return typeof exp === "number" ? exp : null;
  } catch {
    return null;
  }
}

/**
 * Sends the access token to the session route after sign-in and after every refresh (the token
 * is refreshed shortly before it expires while the page is open), and clears the cookie on
 * sign-out. Use inside `<FoxLoginProvider>`. With the default in-memory storage the session
 * ends on reload, and so does the cookie; pass a persistent `storage` to the client to keep it.
 */
export function useSessionSync(opts: SessionSyncOptions = {}): void {
  const fox = useFoxLogin();
  const endpoint = opts.endpoint ?? "/api/foxlogin/session";
  const onChange = useRef(opts.onChange);
  onChange.current = opts.onChange;
  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let last: string | null | undefined;
    let queue: Promise<void> = Promise.resolve();
    const later = (ms: number): void => {
      clearTimeout(timer);
      timer = setTimeout(sync, Math.max(5_000, ms));
    };
    const once = async (): Promise<void> => {
      if (stopped) return;
      let token: string | null;
      try {
        token = await fox.getToken();
      } catch {
        return later(30_000); // offline: keep the cookie, try again
      }
      if (stopped || token === last) return;
      try {
        const res = await fetch(endpoint, token ? { method: "POST", headers: { authorization: `Bearer ${token}` }, credentials: "same-origin" } : { method: "DELETE", credentials: "same-origin" });
        const body = (await res.json().catch(() => ({}))) as { changed?: boolean };
        last = res.ok ? token : undefined;
        if (res.ok && body.changed) onChange.current?.(token !== null);
      } catch {
        return later(30_000);
      }
      const exp = token ? expOf(token) : null;
      if (exp) later(exp * 1000 - Date.now() - 50_000);
    };
    function sync(): void {
      queue = queue.then(once);
    }
    sync();
    const off = fox.onChange(sync);
    return () => {
      stopped = true;
      clearTimeout(timer);
      off();
    };
  }, [fox, endpoint]);
}

/** `useSessionSync` as a component: `<FoxLoginSessionSync onChange={() => router.refresh()} />`. */
export function FoxLoginSessionSync(props: SessionSyncOptions & { children?: ReactNode }): ReactNode {
  useSessionSync(props);
  return createElement(Fragment, null, props.children ?? null);
}
