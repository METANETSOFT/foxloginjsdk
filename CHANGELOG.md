# Changelog

## 0.2.0 — 2026-12-02

- `sendSignInCode` / `signInWithCode` (passwordless email code) and `startPasswordReset` /
  `confirmPasswordReset`.

## 0.1.0 — 2026-12-02

- First release: `FoxLogin` client (sign-up with email code, sign-in, rotating sessions,
  `getToken()` with shared refresh, `onChange`), `verifyToken()` (EdDSA only, JWKS cache) and
  `FoxLoginAdmin` (applications, users) in `foxlogin/server`.
