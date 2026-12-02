# Changelog

## 0.3.0 — 2026-12-02

- **Breaking:** `signIn`, `verifySignUp`, `signInWithCode` and `confirmPasswordReset` now resolve to
  `{ status: "signed_in", user }` or `{ status: "mfa_required", mfaToken }`.
- `verifyMfa({ mfaToken, code })` completes a sign-in for users with two-factor authentication.

## 0.2.0 — 2026-12-02

- `sendSignInCode` / `signInWithCode` (passwordless email code) and `startPasswordReset` /
  `confirmPasswordReset`.

## 0.1.0 — 2026-12-02

- First release: `FoxLogin` client (sign-up with email code, sign-in, rotating sessions,
  `getToken()` with shared refresh, `onChange`), `verifyToken()` (EdDSA only, JWKS cache) and
  `FoxLoginAdmin` (applications, users) in `foxlogin/server`.
