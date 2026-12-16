// foxlogin/vue: the Fox Login client in Vue 3 (plugin and composables).
//
//   import { createFoxLogin } from "foxlogin/vue";
//   app.use(createFoxLogin({ publishableKey: "pk_live_eu_…" }));
//
//   const { isSignedIn, user, getToken } = useAuth();   // in setup()
//
// Nothing touches `window` on import; while rendering on a server the state stays `loading`.
import { computed, inject, shallowRef, type App, type ComputedRef, type InjectionKey, type ShallowRef } from "vue";
import { FoxLoginFrontend, type FoxLoginOptions } from "./client.js";
import { authStore, hasWindow, LOADING, type AuthSnapshot } from "./auth-store.js";
import type { User } from "./types.js";

export type { AuthSnapshot } from "./auth-store.js";
export type { User } from "./types.js";

interface Injected {
  fox: FoxLoginFrontend;
  state: ShallowRef<AuthSnapshot>;
}

const KEY: InjectionKey<Injected> = Symbol("foxlogin");

export interface FoxLoginPlugin<T extends FoxLoginFrontend = FoxLoginFrontend> {
  /** The client (also available with `useFoxLogin()`). */
  client: T;
  install(app: App): void;
}

/**
 * The plugin for `app.use(…)`: a client you made (`FoxLogin`, `FoxLoginFrontend`) or the
 * options to make a `FoxLoginFrontend`.
 */
export function createFoxLogin<T extends FoxLoginFrontend = FoxLoginFrontend>(clientOrOptions: T | FoxLoginOptions): FoxLoginPlugin<T> {
  const fox = (clientOrOptions instanceof FoxLoginFrontend ? clientOrOptions : new FoxLoginFrontend(clientOrOptions)) as T;
  return {
    client: fox,
    install(app) {
      const state = shallowRef<AuthSnapshot>(LOADING);
      if (hasWindow()) {
        const store = authStore(fox);
        state.value = store.get();
        const off = store.subscribe(() => {
          state.value = store.get();
        });
        (app as App & { onUnmount?: (fn: () => void) => void }).onUnmount?.(off);
      }
      app.provide(KEY, { fox, state });
    },
  };
}

function injected(): Injected {
  const v = inject(KEY, null);
  if (!v) throw new Error("foxlogin/vue: install the plugin first: app.use(createFoxLogin(…)).");
  return v;
}

/** The client of the plugin. Name its class for the feature methods: `useFoxLogin<FoxLogin>()`. */
export function useFoxLogin<T extends FoxLoginFrontend = FoxLoginFrontend>(): T {
  return injected().fox as T;
}

export interface UseAuthResult {
  status: ComputedRef<AuthSnapshot["status"]>;
  isLoaded: ComputedRef<boolean>;
  isSignedIn: ComputedRef<boolean>;
  user: ComputedRef<User | null>;
  /** A valid access token (refreshed when needed), or null when signed out. */
  getToken: () => Promise<string | null>;
  signOut: () => Promise<void>;
}

/** Reactive `status`, `isLoaded`, `isSignedIn`, `user`, and `getToken`, `signOut`. */
export function useAuth(): UseAuthResult {
  const { fox, state } = injected();
  return {
    status: computed(() => state.value.status),
    isLoaded: computed(() => state.value.isLoaded),
    isSignedIn: computed(() => state.value.isSignedIn),
    user: computed(() => state.value.user),
    getToken: () => fox.getToken(),
    signOut: () => fox.signOut(),
  };
}

/** Reactive `user`, `isLoaded`, `isSignedIn`. */
export function useUser(): Pick<UseAuthResult, "user" | "isLoaded" | "isSignedIn"> {
  const { user, isLoaded, isSignedIn } = useAuth();
  return { user, isLoaded, isSignedIn };
}
