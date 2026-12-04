# Changelog

## 0.9.0 — 2026-12-04

- `sendSmsCode({ phone })` and `signInWithSms({ phone, code })`: passwordless sign-in with an SMS
  code, sent to the region of the user with that phone number.

## 0.8.0 — 2026-12-04

- `checkIp()`: the visitor's IP country and whether the application allows sign-up and
  sign-in from there (only-listed-countries applications with the IP check on). The server
  refuses with `ip_country_not_allowed` (403).

## 0.7.0 — 2026-12-04

- Two-factor: `setupTotp()`, `enableTotp({ code })`, `disableTotp({ code })`. Sign-in can
  return `mfa_setup_required` (application policy "required"); `setupTotp({ mfaToken })` and
  `enableTotp({ code, mfaToken })` then finish the sign-in. `recoveryCodes` is empty when the
  application turned them off.
- Google: `handleRedirect` returns `profile_required` with `fields` (and `country`) when the
  application requires fields Google does not give; `completeGoogleSignUp` takes `profile`
  and `country` is optional when the redirect carried one.

## 0.6.0 — 2026-12-04

- Multi-region: users are stored in their country's region. `signUp` sends to the region of
  `country`; `signIn`, email codes and password reset ask `/v1/client/locate` first; refresh,
  sign-out, 2FA and profile calls go to the session's region; Google codes are exchanged at
  `fox_region`. New `regionForCountry(country)` and the `regionHosts` option.
- `isValidEmail`, `isValidPhone`, `normalizePhone`, `isValidUsername` (international phone
  numbers with the country code) and `checkAvailability({ field, value })` for usernames and
  phone numbers. `signUp` rejects a malformed email or phone before sending.

## 0.5.0 — 2026-12-03

- `getProfile()` and `updateProfile({ name, profile })`: the signed-in user reads and changes
  their own details (only fields the application marks "user can edit").

## 0.4.0 — 2026-12-03

- Google sign-in: `googleSignInUrl`, `signInWithGoogle` (keeps a random state),
  `handleRedirect` (checks the state, exchanges `fox_code`, reports `country_required` or
  `fox_error`) and `completeGoogleSignUp`. Works the same with Fox Login's Google app and with
  an application's own Google app.
- `getAppConfig()` returns the application's sign-in methods and user fields;
  `signUp` takes `profile` with the values of those fields. `User.profile` holds them.

## 0.3.1 — 2026-12-02

- `FoxLoginAdmin` accepts per-application secret keys (`sk_live_…`) as well as organization API
  keys (`fk_live_…`). Other keys fail with `invalid_api_key`. New `secretKey` option, same as
  `apiKey`.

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
