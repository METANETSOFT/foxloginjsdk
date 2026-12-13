// foxlogin/svelte: the Fox Login client as Svelte stores (Svelte 3, 4 and 5; `$auth` syntax).
//
//   // src/lib/auth.ts
//   import { FoxLoginFrontend } from "foxlogin/frontend";
//   import { foxLoginStores } from "foxlogin/svelte";
//   export const fox = new FoxLoginFrontend({ publishableKey: "pk_live_eu_…" });
//   export const { auth, user } = foxLoginStores(fox);
//
//   {#if $auth.isSignedIn}Hello {$user.email}{/if}
//
// The stores follow the Svelte store contract and do not import svelte. While rendering on a
// server they stay `loading`, so no session leaks between requests.
import type { FoxLoginFrontend } from "./client.js";
import { authStore, hasWindow, LOADING, type AuthSnapshot } from "./auth-store.js";
import type { User } from "./types.js";

export type { AuthSnapshot } from "./auth-store.js";
export type { User } from "./types.js";

/** A Svelte readable store. */
export interface Readable<T> {
  subscribe(run: (value: T) => void): () => void;
}

function derived<T>(fox: FoxLoginFrontend, pick: (s: AuthSnapshot) => T): Readable<T> {
  return {
    subscribe(run) {
      if (!hasWindow()) {
        run(pick(LOADING));
        return () => {};
      }
      const store = authStore(fox);
      let last = pick(store.get());
      run(last);
      return store.subscribe(() => {
        const v = pick(store.get());
        if (v !== last) run((last = v));
      });
    },
  };
}

/** `auth` (the whole snapshot), `user` and `isSignedIn` stores of a client. */
export function foxLoginStores(fox: FoxLoginFrontend): { auth: Readable<AuthSnapshot>; user: Readable<User | null>; isSignedIn: Readable<boolean> } {
  return {
    auth: derived(fox, (s) => s),
    user: derived(fox, (s) => s.user),
    isSignedIn: derived(fox, (s) => s.isSignedIn),
  };
}
