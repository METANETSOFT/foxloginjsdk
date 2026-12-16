# Changelog

## 1.12.0 — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## 0.12.0 — 16 December 2026

Everything since 0.11.0-beta.2: native sign-in (Google One Tap / Credential Manager / Sign in
with Apple), social account linking and email codes for unverified social addresses, identifier
changes with a strong factor, flexible sign-in identifiers (email, phone or username), email
codes as a second factor, framework bindings (React, Next.js, Vue, Svelte, Express, Hono,
Fastify), frontend/server entry points, and four security fixes (fox-operations#3960, #3966,
#3976 below; #3962's profile-phone calls were superseded by identifier changes). Guest sign-up
is removed.

### Security fixes (fox-operations#3966, #3976)

- **#3966, social OAuth sign-in requires state + PKCE (S256).** `signInWithGoogle` and
  `signInWithProvider` generate a PKCE pair with `createPkce()` next to the random `state`, keep
  both in `sessionStorage` and send `code_challenge` / `code_challenge_method=S256`;
  `handleRedirect` sends the kept `code_verifier` at the token exchange, so a leaked `fox_code`
  can't be redeemed by a browser that never started the flow. **Breaking**: both methods are now
  `async` (`Promise<void>`), and `googleSignInUrl` / `oauthSignInUrl` take a required `state`
  and `codeChallenge`.
- **#3976, cross-tab sessions.** `refresh()` is coordinated across tabs with the Web Locks API
  (a second tab re-reads the just-rotated refresh token instead of sending a stale one), and
  `signOut()` tells other tabs at once over a `BroadcastChannel`. New export
  `storageKeyForKey(publishableKey)` (drop another application's stored session on sign-out).

### Server numbers in ids (`usr_eu1_…`)

- Newer servers put their number after the region in user ids (`usr_eu1_…` = server 1 of
  region `eu`). The region is the leading lowercase letters; trailing digits are ignored, so
  `usr_eu1_…`, `prt_eu1_…`, `fit_eu1_…` and `pk_live_eu1_…` route to region `EU`
  (`https://eu.auth.foxlogin.app`), exactly like the older `usr_eu_…`. Earlier versions did not
  recognise such an id and fell back to the `rgn` claim or the entry host.

### Identifier changes: a strong factor, then a code to the new value (2026-12-15)

The server changed how an end user changes their own email, phone or username:

- An email or phone add / change now has the steps `factor` (authenticator app, passkey or
  recovery code; SMS and email codes never count) then `new_code` (sent to the new value once the
  factor is done). **No code is sent to the old value any more.** A delete, or a username add /
  change, has `factor` only. The guest / required-kind exemptions (`new_code` only) are unchanged.
- `submitOldCode` is **deprecated**: only changes started before 2026-12-15 carry an `old_code`
  step. It keeps working for those. `IdentifierChangeStep.step` keeps `"old_code"` for them.
- `updateProfile` changing an email, phone or username now answers `409
  identifier_change_2fa_required` (new `ErrorCodes.identifierChange2faRequired`) with
  `details.field`, `details.factors` (the strong factors the account has; empty means set one up
  first) and `details.steps` (`["factor", "new_code"]`). Use `startIdentifierChange`.
- The Management API is unchanged: `users.update` still answers `409
  identifier_change_required`, and the owner changes identifiers directly with
  `users.identifiers` (no codes, no 2FA).
- `foxlogin/frontend/profile-phone` (`startProfilePhone`, `confirmProfilePhone`,
  `removeProfilePhone`) and the `client.profile.phone.*` operations are removed (never in a
  release): the server has no such routes; the sign-in phone changes with
  `startIdentifierChange({ action: "add" | "change" | "delete", kind: "phone", ... })`.

### Application update carries every setting

- `ApplicationUpdate` (input of `applications.update`) now types every setting `PATCH
  /v1/applications/{app_id}` accepts, among them the security settings `password`, `lockout`,
  `session`, `block_disposable_email` and `allowed_origins` (browser origins that may use the
  publishable key; replaces the list, `[]` allows every origin).

### Social accounts: unverified email codes, link and unlink while signed in

- `email_code_required`: a social sign-in whose provider did not verify the address now comes
  back from `handleRedirect` (`fox_status=email_code_required`, `fox_ticket`, `fox_region`) and
  `signInWithIdToken` as `EmailCodeRequired { ticket, region }`. Finish with
  `startSocialEmailCode({ ticket, region })` (`POST /v1/client/oauth/email_code/start`,
  operation `client.oauth.email_code.start`) and `finishSocialEmailCode({ ticket, code,
  country?, region })` (`POST /v1/client/oauth/email_code`, operation `client.oauth.email_code`),
  which resolves to a `SignInResult`, `country_required` or `LinkRequired`.
- Signed in: `listSocialAccounts()`, `startSocialLink({ provider, redirectUri, state? })`
  (`{ url, expiresIn }`; the return is `social_link_ready` from `handleRedirect`),
  `finishSocialLink({ ticket, region? })`, `linkSocialNative({ provider, idToken, nonce })` and
  `unlinkSocialAccount({ provider })` (operations `client.social_accounts.*`). Types
  `SocialAccount`, `SocialLinkStart`, `EmailCodeRequired`, `SocialLinkReady`.
- **Type change**: `RedirectResult` has two more members (`email_code_required`,
  `social_link_ready`); an exhaustive `switch` on it needs the new cases.
- `AppConfig.providers.apple.native_only` and `Provider.native_only`: Apple sign-in that works
  only in the iOS app (hide the web button).
- `ErrorCodes`: `usernameReserved`, `socialAccountInUse`, `lastSignInMethod`,
  `appleNativeOnly`, `emailCodeRequired`.

### Removed: guest sign-up

- **Breaking**: `signUpAsGuest` is gone (the server no longer has `POST /v1/client/sign_up/guest`,
  operation `client.sign_up.guest`), and so are `AppConfig.identifiers.guest` and
  `ErrorCodes.guestDisabled` (`guest_disabled`). A guest is now an ordinary username account
  your server creates with the secret key: `admin.users.create(appId, { username, password,
  country })` (no email or phone); the app then signs in with `signIn({ identifier: username,
  password })`. An `identifiers.guest` key from older servers is ignored, and `"guest"` stays a
  readable `Identifier.source` of older accounts.

### Native sign-in (Google One Tap, Credential Manager, Sign in with Apple)

- `signInWithIdToken({ provider, idToken, nonce, country?, profile?, name? })` on `FoxLogin`,
  and as a function in `foxlogin/frontend/social` (`POST /v1/client/oauth/native`, operation
  `client.oauth.native`): signs in with a Google or Apple ID token the app already has
  (Google One Tap or the Sign in with Google button on the web, Credential Manager on
  Android, Sign in with Apple), without a redirect. Resolves to the usual `SignInResult`,
  `{status: "country_required", ticket}` (finish with `completeGoogleSignUp`) or
  `LinkRequired` (finish with `linkAccount`).
- `createNativeNonce()` (`raw` for Fox Login, `hashed` = SHA-256 hex for the provider) and
  `sha256Hex()`, exported from `foxlogin` and `foxlogin/frontend`; types `NativeNonce` and
  `NativeProvider`.

### Security fix (fox-operations#3960): `applicationId` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`verifyToken` (and the Express/Hono/Fastify/Next.js bindings built on it) only compared the
token's application when a caller explicitly passed `applicationId` — the default accepted
*any* application's token. A free account could mint a token on its own application, set
`labels: {role: "admin"}` or a spoofed `email`/`email_verified`, and a victim backend that
forgot to pass `applicationId` would accept it: privilege escalation / account takeover
across tenants. Fox Login's own servers were not affected.

- **Breaking:** `verifyToken` now throws `401 missing_application_id` by default unless the
  caller passes `applicationId` (recommended) or explicitly opts out with `multiApp: true`
  for a backend that deliberately serves more than one of its own applications and checks
  `claims.app`/`claims.aud` itself.
- New `SessionClaims.aud` (optional): the application a token was issued for. `verifyToken`
  compares `aud`, falling back to the legacy `app` claim for tokens signed before this change.
- Migration: pass `applicationId: "<your app id>"` to every `verifyToken` call and every
  server adapter's options (or `multiApp: true` if you intentionally verify tokens from more
  than one of your own applications and check the audience yourself).

### Breaking changes (flexible sign-in identifiers)

- **`User.email` is `string | null`.** An account may sign in with a phone number or a username
  only (or be a guest). New on `User`: `phone`, `phone_verified`, `username`, `identifiers`
  (`{id, kind, value, verified, verified_at, primary, source, state}`), `frozen`,
  `identifier_change` (Management API).
- **`SignInResult` has a new case, `status: "requirements"`** (`requirements`, `details: {fields,
  identifiers, verify}`, `requirementsToken`, `expiresIn`): code that switches over the statuses
  must handle it. Such a sign-in is never stored as a session; `completeRequirements()` turns it
  into one. A second step (`verifyMfa`, …) or a refresh that answers with a restricted pair throws
  `403 requirements_pending` and keeps the requirements at `fox.requirements` (a refresh signs out).
- **`verifyToken` and every server binding** (Express, Hono, Fastify, Next.js) refuse a token with a
  non-empty `req` claim with `403 requirements_pending`.
- **`signUp` returns `SignUpResult`**: `{status: "verification_sent", channel}` or, for a
  username-only sign-up, a sign-in outcome. Its input takes `email?`, `phone?`, `username?`,
  `password?` (at least one identifier; `missing_identifier` otherwise) and no `labels` (the server
  answers `400 labels_not_allowed`; set labels from your backend with `admin.users.setLabels`).
  A bad top-level `phone` is `invalid_phone` (`profile.phone` stays `invalid_field`).
- **`completeSignUp`**: `password` is optional; a username-only sign-up sends `{username, country}`
  without a code.
- **`admin.users.create`**: `email` is optional (`email`, `phone` or `username`, at least one).
- `FieldRule.mode` may be `on` (= `optional`); `refusalOf` returns four more codes
  (`strong_factor_required`, `requirements_pending`, `identifiers_frozen`, `link_stale`), so an
  exhaustive switch over `FoxRefusal["code"]` must handle them.
- `GET /v1/client/app` no longer sends `label_groups` (this SDK never typed it); end users do not pick labels.

### Added

- One sign-in box: `signIn({identifier})`, `sendSignInCode({identifier})`,
  `verifySignInCode({identifier, code})`, `startPasswordReset({identifier})`,
  `confirmPasswordReset({identifier, code, password})`, `locate({identifier})`, a public
  `hostForIdentifier(typed)`, and `identifierKind(typed, defaultCallingCode)` (the server's rule).
- `signUp` / `verifySignUp` / `startSignUp` / `checkSignUpCode` / `completeSignUp` with `phone` or
  `identifier`; `signUpAsGuest({country})` (`403 guest_disabled`).
- Requirements: `completeRequirements()`, `fox.requirements`, `cancelRequirements()`;
  `getProfile` / `updateProfile` and the identifier calls work with the requirements token.
- `foxlogin/frontend/identifiers` (and `FoxLogin` methods): `listIdentifiers`,
  `startIdentifierChange`, `submitOldCode`, `passkeyOptionsForChange`, `submitFactor`,
  `confirmIdentifierChange`, `resendIdentifierChangeCode`, `cancelIdentifierChange`,
  `makeIdentifierPrimary`, `disputeIdentifierChange`, `restoreIdentifierDispute`;
  `verifyIdentifierChangeWithPasskey` in `foxlogin/frontend/passkeys`.
- `AppConfig.identifiers` (`email`, `phone`, `username` modes, `guest`, `default_calling_code`);
  custom fields carry `off_since`.
- `SessionClaims`: `phone_number`, `phone_number_verified`, `preferred_username`, `req`.
- Management API: `users.list` (with `emailVerified` / `phoneVerified` filters), `users.update`,
  `users.setLabels` (`PUT …/labels`), `users.identifiers.{list,add,update,delete}`,
  `users.unfreeze`, `links.verify(token, {expectEmail, expectUserId})` (`410 link_stale`);
  `202 {status: "approval_requested", request}` is typed.
- `ErrorCodes` constants: `strong_factor_required`, `link_stale`, `requirements_pending`,
  `identifier_taken`, `identifier_change_required`, `last_identifier`, `required_identifier`,
  `identifiers_frozen`, `labels_not_allowed`, `guest_disabled`, `missing_identifier`, `plan_limit`,
  `custom_field_not_deletable`, `invalid_phone`, `invalid_username`.
- Built-in operations for the new endpoints (`client.identifiers.*`, `client.requirements.complete`,
  `client.sign_up.guest`, `client.sign_in.code[.verify]`, `users.identifiers.*`, `users.unfreeze`,
  `users.labels.set`, `users.list`, `users.update`, `links.verify`); see SDK-SPEC.md.

### Earlier in this release

- **Email codes as a second factor** (application setting `mfa.email`): `setupEmailMfa`,
  `enableEmailMfa` (also with `mfaToken` during `mfa_setup_required`), `sendMfaEmailCode` for
  the sign-in step, `sendEmailMfaCode`, `removeEmailMfa`; `verifyMfa` and `stepUp` take
  `factor: "email"`; `MfaFactor` and `TwoFactorStatus` know `email`.
- **Framework bindings in the same package** (each framework an optional peer dependency;
  the core entry points and their size are unchanged): `foxlogin/react` (`FoxLoginProvider`,
  `useFoxLogin`, `useAuth`, `useUser`, `SignedIn`, `SignedOut`, `Protect`, `withAuth`;
  `useSyncExternalStore`, SSR-safe); `foxlogin/next` (`auth`, `requireAuth`, `getSession`,
  `withSession`, `foxLoginProxy` for `proxy.ts` / `middleware.ts`, `sessionRoute` for the
  httpOnly session cookie) and `foxlogin/next/client` (the React bindings plus
  `FoxLoginSessionSync`); `foxlogin/express`, `foxlogin/hono`, `foxlogin/fastify`
  (`requireAuth`, `optionalAuth`; the Fastify plugin `foxLogin`); `foxlogin/vue`
  (`createFoxLogin`, `useAuth`, `useUser`, `useFoxLogin`); `foxlogin/svelte`
  (`foxLoginStores`). Server bindings read `Authorization: Bearer`, else the `foxlogin_token`
  cookie, and verify with `verifyToken`; no secret key.
- **Frontend and server entry points.** `foxlogin/frontend` (`FoxLoginFrontend`, the core
  client) and `foxlogin/server` (`FoxLoginServer` = `FoxLoginAdmin`, `verifyToken`). Features
  are separate modules of functions taking the client first: `foxlogin/frontend/social`,
  `/magic-link`, `/passkeys`, `/mfa`, `/sms`, `/hosted`, `/invitations`. Unused ones are left out
  of the bundle (a core-only bundle is about 28 KB minified against 42 KB for everything).
  `FoxLogin` from `foxlogin` (or `foxlogin/frontend/all`) keeps every method and is unchanged.
- Passkeys: a page whose origin does not fit the application's `passkeys.rp_id` / `origins` now throws `passkey_origin_mismatch` (was `passkey_cancelled`).
- `handleRedirect` from `foxlogin/frontend/social` handles social returns only; magic links have
  `handleMagicLinkRedirect`. `FoxLogin.handleRedirect` still does both.
- `FOXLOGIN_BASE_URL` environment variable: the deployment root (e.g. `https://api-staging.foxlogin.app`) where the discovery document is read, for `FoxLogin`, `FoxLoginAdmin` and `verifyToken`. Explicit `baseUrl` / `discoveryUrl` options win.

## 0.11.0-beta.2 — 2026-12-13

The rest of SDK contract 0.11: username sign-in, server-side token check, agent accounts.

- **Sign in with a username.** `signIn({ identifier, password })` sends `{identifier, password}`;
  `identifier` is the email address or, where the application's `sign_in.username` is on, the
  username. `signIn({ email, password })` works as before. Before signing in the SDK locates an
  address as an email and, with `sign_in.username` on, anything without `@` as a username.
  `AppConfig.sign_in.username` is typed.
- **`fox.locate({ username })`** (or `{ email }`, `{ phone }`): the user's region and its host.
- **`admin.tokens.verify(appId, token)`** → `POST /v1/applications/{app_id}/tokens/verify`:
  `{ valid, alg, claims }`. Server only (refused with `403 secret_key_in_browser` from a
  browser); a fallback for platforms that cannot verify an algorithm locally. Local
  `verifyToken`, which already verifies EdDSA and ML-DSA-44, stays the default.
- **`admin.applications.create({ …, tokenAlg })`** (`token_alg`: `EdDSA` or `ML-DSA-44`) and
  **`admin.applications.update(appId, { sign_in: { username: true } })`** (`PATCH`).
- **`admin.organization.claimLink()`** → `POST /v1/claim-link`: `{ claim_url }` for an
  organization an AI agent opened over the MCP server (`https://api.foxlogin.app/mcp`).
- New error codes pass through as `FoxLoginError.code`: `required_after_users`,
  `username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
  `claim_not_found`, `agent_sign_ups_closed`.

## 0.11.0-beta.1 — 2026-12-11

SDK contract 0.11: hosts and paths come from the deployment's discovery document.

- **Discovery.** Every call looks its operation up in
  `GET /.well-known/foxlogin-configuration` (method, path, kind of server) and goes to the host
  the document names: region hosts, the Management API, the key sets. A region or path added
  later is used without updating the package. The document is read on first use, kept for its
  `max-age` (memory, and the session `storage` in the client), revalidated with `If-None-Match`
  on servers and through the browser cache in browsers. When it cannot be read the last good
  copy is used, and without one the built-in hosts and paths; a document naming a host outside
  `foxlogin.app` is ignored.
- **New options** `discoveryUrl` and `allowedHosts` (client, `FoxLoginAdmin`, `verifyToken`);
  `baseUrl` now also reads the document from that host and trusts it. `http` only for localhost.
- **New methods.** `fox.request(operation, { params, query, body, region })`,
  `fox.operationUrl(operation, …)`, `fox.getDiscovery()`; `admin.request(operation, …)`,
  `admin.getDiscovery()`.
- **verifyToken** loads the key set of every region the document lists (`jwks_uris`) and
  checks `iss` against the document's `issuer`; an unknown `kid` refreshes the document first.
  New option `issuer`. With `jwksUrl`, `jwks` or `keys` no document is read and the issuer is
  `https://api.foxlogin.app` unless `issuer` says otherwise.
- The URL builders (`hostedSignInUrl`, `oauthSignInUrl`, `googleSignInUrl`) return at once, so
  they use the document already read (or the built-ins before the first read).

## 0.10.0-beta.1 — 2026-12-10

Pre-release: it follows server features that are not on the production service yet.

- **Calls after sign-in go to the account's region.** Refresh, sign-out, profile, password,
  sessions, two-factor setup, step-up, passkeys and SMS go to the host of the region the
  account lives in (the user's `region`, else the token's `rgn`, else the `usr_<region>_` id),
  whichever host the sign-in went to. Before, a session could keep the entry host (EU) for an
  account in TR, and those calls were refused (`401 invalid_token`, which also signed out on
  refresh); with a `baseUrl` override, an account of the entry region was sent to the public
  host instead of `baseUrl`. A `409 wrong_region` on such a call is followed once and its host
  remembered. New `accountHost()`: the host for your own calls with `getToken()`.

- **Token verification.** `verifyToken` picks the key by the token's `kid` and accepts
  ML-DSA-44 tokens (FIPS 204, RFC 9964, JWK type `AKP`) next to EdDSA, for applications that
  set `token_alg`. A token whose `alg` is not the algorithm of its key is refused. ML-DSA comes
  from `@noble/post-quantum` (new dependency of `foxlogin/server`). New option `jwks` (a JSON
  key set; `keys` still works for EdDSA) and `fetch`.
- **Token claims.** `SessionClaims` has the optional `amr`, `auth_time`, `mfa`, `mfa_time`,
  `email` and `email_verified`. `requireFreshAuth(claims, { maxAge, mfa, mfaMaxAge })` checks
  them before a sensitive action; `fox.stepUp({ password })` / `stepUp({ code })` gets the
  fresh token.
- **Sign-up in steps:** `startSignUp`, `checkSignUpCode`, `completeSignUp`.
- **Password reset by link:** `startPasswordReset({ email, redirectUrl })` can resolve to
  `link_sent`; `checkPasswordResetLink`, `confirmPasswordResetLink`.
- **Passkeys:** `registerPasskey`, `listPasskeys`, `renamePasskey`, `deletePasskey`,
  `signInWithPasskey` (no email typed), `verifyMfaWithPasskey`, and the start/finish pairs
  behind them. Sign-in results carry `factors` when the server sends them.
- **Invitations:** `lookupInvitation`, `acceptInvitation`; in `foxlogin/server`
  `invitations.create`, `bulk`, `list`, `get`, `revoke`, `resend`.
- **More providers:** `oauthSignInUrl` and `signInWithProvider` for Microsoft, GitHub and
  Apple (and Google); `handleRedirect` handles all of them and magic links
  (`sendMagicLink`, `signInWithMagicLink`). In `foxlogin/server`: `providers.list`, `get`,
  `update`.
- **SMS as a second factor:** `sendMfaSmsCode`, `verifyMfa({ factor: "sms" })`,
  `setupSmsMfa`, `enableSmsMfa`, `sendSmsMfaCode`, `removeSmsMfa`.
- **Hosted sign-in pages:** `signInWithHostedPage`, `handleHostedRedirect` (S256 PKCE and a
  state check), `hostedSignInUrl`, `createPkce`, `exchangeHostedCode`, `hostedSignOutUrl`.
- `foxlogin/server`: `users.batch`, `users.listPasskeys`, `users.deletePasskey`.
- Node.js 20.19 or newer (was 20).
- **Labels are a string or a list of strings.** `User.labels` and `SessionClaims.labels` are
  now `Labels` (`Record<string, string | string[]>`), like invitation labels already were, and
  `users.create` accepts `Labels`. The server sends a list for a label group with
  `selection: multiple`. **Breaking for TypeScript only:** code that reads a label as a
  `string` has to narrow it first (`typeof v === "string"`); nothing changes at run time.
- **Magic links are bound to the browser that asked (PKCE, S256).** `sendMagicLink` makes a
  verifier, keeps it (`localStorage` on a page, for 15 minutes after the last request; the
  client instance elsewhere) and sends `code_challenge`; `signInWithMagicLink` and
  `handleRedirect` send `code_verifier`. A browser that did not ask gets the result
  `{ status: "link_other_browser" }` instead of an error. New `signInWithMagicLinkCode({ email,
  code })` for the six-digit code of the same email. Optional `codeChallenge` / `codeVerifier`
  for applications that keep the verifier themselves. **Changed at run time:** `sendMagicLink`
  now sends `code_challenge` (the server requires it) and writes one `localStorage` key
  (`foxlogin:<key prefix>:magic`).
- **`link_required`.** `handleRedirect` (and `completeGoogleSignUp`) can resolve to
  `{ status: "link_required", ticket, region }` when a social sign-in's address belongs to an
  existing account; before, that return fell through to a failing code exchange. Finish with
  `sendLinkCode` + `linkAccount({ code })`, or `linkAccount` without a code while signed in to
  that account.
- **Step-up with SMS:** `stepUp({ code, factor })` (`factor` is sent only when given) and
  `sendStepUpSmsCode()`.
- **Own account:** `changePassword`, `listSessions`, `revokeSession`, `revokeOtherSessions`;
  `getProfile` / `updateProfile` results carry `has_password` and `two_factor`
  (`TwoFactorStatus`). New types `OwnSession`, `TwoFactorStatus`.
- **Typed refusals:** `refusalOf(error)` returns a `FoxRefusal` for `sign_ups_paused`,
  `reauthentication_required` (`maxAgeSeconds`, `secondFactor`), `second_factor_not_passed`,
  `mfa_locked`, `too_many_wrong_codes` and `sms_limit_reached` (`retryAfter`), else `null`.
  `FoxLoginError` itself is unchanged.
- **Breaking for TypeScript only:** the result types widened. `signInWithMagicLink` returns
  `MagicLinkResult` (adds `link_other_browser`), `handleRedirect` returns `RedirectResult |
  null` (adds `link_other_browser` and `link_required`), `completeGoogleSignUp` returns
  `SignInResult | LinkRequired`. Code that switches over every `status` needs the new cases.

Not changed: every other existing call and result at run time. `verifyToken` now also refuses a token without a
`kid` or without `sub` (Fox Login never issued such tokens).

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
