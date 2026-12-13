"use client";
// foxlogin/react: the Fox Login client in React (18 and later; React Native too).
//
//   import { FoxLoginProvider, useAuth, SignedIn, SignedOut } from "foxlogin/react";
//
//   <FoxLoginProvider options={{ publishableKey: "pk_live_eu_…" }}>…</FoxLoginProvider>
//
// The provider takes a client you made (`FoxLogin` or `FoxLoginFrontend`) or the options to make
// one. Nothing touches `window` on import; while rendering on a server the state is `loading`.
import { createContext, createElement, Fragment, useContext, useMemo, useState, useSyncExternalStore, type ComponentType, type ReactNode } from "react";
import { FoxLoginFrontend, type FoxLoginOptions } from "./client.js";
import { authStore, LOADING, type AuthSnapshot } from "./auth-store.js";
import type { User } from "./types.js";

export type { AuthSnapshot } from "./auth-store.js";
export type { User } from "./types.js";

const FoxContext = createContext<FoxLoginFrontend | null>(null);

export type FoxLoginProviderProps =
  | { client: FoxLoginFrontend; options?: never; children?: ReactNode }
  | { options: FoxLoginOptions; client?: never; children?: ReactNode };

/**
 * Makes the client available to `useFoxLogin`, `useAuth`, `useUser`, `<SignedIn>` and
 * `<SignedOut>`. With `options` a `FoxLoginFrontend` is made once per provider; pass `client`
 * to use `FoxLogin` (every feature) or a client shared with code outside React.
 */
export function FoxLoginProvider(props: FoxLoginProviderProps): ReactNode {
  const [fox] = useState<FoxLoginFrontend>(() => props.client ?? new FoxLoginFrontend(props.options as FoxLoginOptions));
  return createElement(FoxContext.Provider, { value: props.client ?? fox }, props.children);
}

/**
 * The client of the nearest `<FoxLoginProvider>`. Name its class for the feature methods:
 * `useFoxLogin<FoxLogin>()`.
 */
export function useFoxLogin<T extends FoxLoginFrontend = FoxLoginFrontend>(): T {
  const fox = useContext(FoxContext);
  if (!fox) throw new Error("useFoxLogin: wrap the component in <FoxLoginProvider>.");
  return fox as T;
}

const serverSnapshot = (): AuthSnapshot => LOADING;

/** The auth snapshot; re-renders on sign-in, sign-out and a changed user, not on token refresh. */
function useSnapshot(): AuthSnapshot {
  const fox = useFoxLogin();
  const store = authStore(fox);
  return useSyncExternalStore(store.subscribe, store.get, serverSnapshot);
}

export type UseAuthResult = AuthSnapshot & {
  /** A valid access token (refreshed when needed), or null when signed out. Send it as `Authorization: Bearer`. */
  getToken: () => Promise<string | null>;
  signOut: () => Promise<void>;
};

/** `{ status, isLoaded, isSignedIn, user, getToken, signOut }`. `status` is `loading` until the stored session has been read. */
export function useAuth(): UseAuthResult {
  const fox = useFoxLogin();
  const snap = useSnapshot();
  return useMemo(() => ({ ...snap, getToken: () => fox.getToken(), signOut: () => fox.signOut() }), [fox, snap]);
}

/** `{ isLoaded, isSignedIn, user }`. */
export function useUser(): { isLoaded: boolean; isSignedIn: boolean; user: User | null } {
  const { isLoaded, isSignedIn, user } = useSnapshot();
  return { isLoaded, isSignedIn, user };
}

/** Renders its children only when signed in. */
export function SignedIn(props: { children?: ReactNode }): ReactNode {
  return useSnapshot().status === "signed_in" ? createElement(Fragment, null, props.children) : null;
}

/** Renders its children only when signed out (not while loading). */
export function SignedOut(props: { children?: ReactNode }): ReactNode {
  return useSnapshot().status === "signed_out" ? createElement(Fragment, null, props.children) : null;
}

export interface ProtectProps {
  children?: ReactNode;
  /** Shown when signed out or when `condition` says no. Default: nothing. */
  fallback?: ReactNode;
  /** Shown while the stored session is read. Default: nothing. */
  loading?: ReactNode;
  /** An extra check on the signed-in user, e.g. `(u) => u.email_verified`. */
  condition?: (user: User) => boolean;
}

/**
 * Renders its children for a signed-in user (who passes `condition`), else `fallback`. This
 * only hides UI: protect the data on your server (`verifyToken`, `foxlogin/next`, …).
 */
export function Protect(props: ProtectProps): ReactNode {
  const snap = useSnapshot();
  if (snap.status === "loading") return createElement(Fragment, null, props.loading ?? null);
  const ok = snap.status === "signed_in" && (!props.condition || props.condition(snap.user));
  return createElement(Fragment, null, ok ? props.children : (props.fallback ?? null));
}

/** `Component` wrapped in `<Protect>`: rendered only for a signed-in user. */
export function withAuth<P extends object>(Component: ComponentType<P>, opts: Omit<ProtectProps, "children"> = {}): ComponentType<P> {
  const Wrapped = (props: P): ReactNode => createElement(Protect, opts, createElement(Component, props));
  Wrapped.displayName = `withAuth(${Component.displayName ?? Component.name ?? "Component"})`;
  return Wrapped;
}
