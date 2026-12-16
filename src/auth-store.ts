// Internal: the auth state of a client as one cached snapshot, for the UI adapters
// (foxlogin/react, foxlogin/vue, foxlogin/svelte). Not a public entry point.
import type { AuthState, FoxLoginFrontend } from "./client.js";
import type { User } from "./types.js";

/**
 * The auth state for UI code. `loading` until the stored session has been read (and always
 * while rendering on a server), then `signed_in` or `signed_out`.
 */
export type AuthSnapshot =
  | { status: "loading"; isLoaded: false; isSignedIn: false; user: null }
  | { status: "signed_in"; isLoaded: true; isSignedIn: true; user: User }
  | { status: "signed_out"; isLoaded: true; isSignedIn: false; user: null };

/** @internal */
export interface AuthStore {
  get(): AuthSnapshot;
  subscribe(listener: () => void): () => void;
}

/** @internal */ export const LOADING: AuthSnapshot = Object.freeze({ status: "loading", isLoaded: false, isSignedIn: false, user: null });
const SIGNED_OUT: AuthSnapshot = Object.freeze({ status: "signed_out", isLoaded: true, isSignedIn: false, user: null });

const stores = new WeakMap<FoxLoginFrontend, AuthStore>();

/**
 * One store per client. The snapshot object only changes when the status or the user changes
 * (not on a token refresh), so it can be compared by identity (`useSyncExternalStore`).
 * @internal
 */
export function authStore(fox: FoxLoginFrontend): AuthStore {
  let store = stores.get(fox);
  if (store) return store;
  let snap: AuthSnapshot = LOADING;
  let userJson = "";
  const listeners = new Set<() => void>();
  const set = (s: AuthState): void => {
    let next: AuthSnapshot;
    if (s.status === "signed_in") {
      const json = JSON.stringify(s.user);
      if (snap.status === "signed_in" && json === userJson) return;
      userJson = json;
      next = { status: "signed_in", isLoaded: true, isSignedIn: true, user: s.user };
    } else {
      if (snap.status === "signed_out") return;
      next = SIGNED_OUT;
    }
    snap = next;
    for (const l of listeners) l();
  };
  fox.onChange(set);
  fox.ready().then(
    () => set(fox.state),
    () => set(fox.state),
  );
  store = {
    get: () => snap,
    subscribe(listener) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
  };
  stores.set(fox, store);
  return store;
}

/** `true` where there is a page to update (not while rendering on a server). @internal */
export function hasWindow(): boolean {
  return typeof (globalThis as { window?: unknown }).window !== "undefined";
}
