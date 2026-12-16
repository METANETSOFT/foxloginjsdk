# Fox Login SDK contract (v0.1)

Every official SDK implements the parts of this contract that fit its platform. Names follow the
language's conventions (camelCase, snake_case, PascalCase) but keep these meanings.

## Hosts

| Purpose | URL |
|---|---|
| Management API (your backend, secret key or organization API key) | `https://api.foxlogin.app/v1` |
| End-user endpoints (SDK in browser/app, publishable key) | `https://<region>.auth.foxlogin.app` |
| Public keys for token verification | `https://api.foxlogin.app/.well-known/jwks.json` (also on each region host) |

**Region from the publishable key.** A publishable key looks like `pk_live_<region>_<random>`
(`pk_live_eu_…`, `pk_live_tr_…`). The SDK takes the region from the key and builds the host
`https://<region>.auth.foxlogin.app`. The developer never passes a region. A `baseUrl` option
overrides the host (tests, self-hosting).

**`FOXLOGIN_BASE_URL` environment variable.** Every SDK that runs where environment variables
exist reads `FOXLOGIN_BASE_URL` (trimmed; empty means unset; trailing `/` removed). It names
the deployment root where the discovery document is served (e.g.
`https://api-staging.foxlogin.app`): the client reads the document there and takes region
hosts from it, the admin client uses it as the Management API base, and token verification
reads the document's issuer and key sets from it. Its host is trusted by the host check.
Precedence: explicit `baseUrl` / `discoveryUrl` option > `FOXLOGIN_BASE_URL` > built-in hosts.
Platforms without a process environment (browsers, mobile apps) skip it.


## Frontend and server split (all SDKs)

Every SDK has two main entry points, named **Frontend** and **Server**, so a developer (and an
AI agent) sees at the import which side the code is for:

- **Frontend** (publishable key, browser / mobile / desktop app): the core client
  `FoxLoginFrontend` with configuration, sign-up (one call and in steps), password and
  email-code sign-in, password reset, the second sign-in step with a code (`verifyMfa`),
  tokens and refresh, profile, own sessions, sign-out.
- **Server** (secret or organization key, backend only): `FoxLoginServer` (the Management API
  client; the old admin class name stays as an alias) and token verification.
- **Feature modules** of the frontend, each importable on its own: `social` (Google,
  Microsoft, GitHub, Apple, social return page, account linking), `magic-link`, `passkeys`,
  `mfa` (TOTP, SMS second factor, step-up), `sms` (SMS sign-in), `hosted`, `invitations`.
  A feature is functions (or extension methods) that take the core client; code that does
  not import a feature does not carry it after compilation or bundling.
- The all-in-one frontend class of earlier versions (`FoxLogin`) stays, built on the split.
- An SDK whose platform has only one side (a mobile-only SDK, a backend-only SDK) ships only
  that side, under the same names.

Per language: JS `foxlogin/frontend`, `foxlogin/frontend/<feature>`, `foxlogin/server`
(subpath exports, `sideEffects: false`); Python `foxlogin.frontend`,
`foxlogin.frontend.<feature>`, `foxlogin.server`; Go packages `.../frontend`,
`.../frontend/<feature>`, `.../server`; Rust cargo features `frontend`, `server` and one per
feature, modules `frontend::<feature>`, `server`; Java/Kotlin packages `app.foxlogin.frontend`,
`app.foxlogin.frontend.<feature>`, `app.foxlogin.server` (R8/ProGuard drop the unused);
.NET namespaces `FoxLogin.Frontend`, `FoxLogin.Frontend.<Feature>`, `FoxLogin.Server`
(trimming-safe, extension methods); Dart libraries `package:foxlogin/frontend.dart`,
`package:foxlogin/frontend/<feature>.dart`, `package:foxlogin/server.dart`; Swift package
products/targets `FoxLoginFrontend`, `FoxLogin<Feature>`, `FoxLoginServer`; PHP namespaces
`FoxLogin\Frontend`, `FoxLogin\Server`; Ruby `foxlogin/frontend`, `foxlogin/server`.

## 1. Client part (browser, mobile, desktop) — publishable key

Header on every call: `X-Fox-Publishable-Key: <pk>`. JSON bodies. Errors use the envelope
`{"error": {"code", "message", "region", "retryable", "details"}}`; SDKs raise/throw a
`FoxLoginError` with `status`, `code`, `message`, `retryable`, `retryAfter` (seconds, from the
`Retry-After` header).

| Method | HTTP | Body | Success |
|---|---|---|---|
| `signUp({email, password, country, name?})` | `POST /v1/client/sign_up` | same | `202 {"status":"verification_sent"}` — always, also when the email already has an account |
| `verifySignUp({email, code})` | `POST /v1/client/sign_up/verify` | same | `200` Session |
| `signIn({email, password})` | `POST /v1/client/sign_in` | same | `200` Session |
| `refresh()` | `POST /v1/client/token` | `{"refresh_token"}` | `200` TokenPair (new refresh token; the old one is now invalid) |
| `signOut()` | `POST /v1/client/sign_out` | `{"refresh_token"}` | `204` |
| `sendSignInCode({email})` | `POST /v1/client/sign_in/email_code` | same | `202 {"status":"code_sent"}` — always |
| `signInWithCode({email, code})` | `POST /v1/client/sign_in/email_code/verify` | same | `200` Session |
| `startPasswordReset({email})` | `POST /v1/client/password_reset` | same | `202 {"status":"code_sent"}` — always |
| `confirmPasswordReset({email, code, password})` | `POST /v1/client/password_reset/confirm` | same | `200` Session; all earlier sessions end |
| `getToken()` | — | — | a valid access token, refreshing first when it expires in < 60 s; `null` when signed out |

Session = `{"user": User, "session_id", "access_token", "refresh_token", "token_type": "Bearer", "expires_in": 600}`.
TokenPair = the same without `user`.
User = `{"id", "region", "email", "email_verified", "name", "country", "status", "labels", "created_at", "last_sign_in_at"}`.

**Labels.** `labels` is always a JSON object. Each key is 1 to 64 letters, digits, `_`, `-` or
`.`; an object has at most 50 keys. Each value is **a string or a list of strings**: a string of
at most 256 characters, or a list of at most 50 such strings (the list may be empty). No other
value shape exists. Which of the two a key has follows the application's label group for that
key (`selection: single` → a string, `multiple` → a list); a key without a group may be either.
This is the same wherever labels appear: `User.labels` (client and Management API), the
`labels` of an invitation (`lookupInvitation` and the Management API), the `labels` claim of a
session token, and the `labels` sent when creating or updating a user or creating
invitations. An SDK with typed models MUST decode both shapes and MUST be able to send both; it
MUST NOT model labels as a string→string map.


**Two-factor authentication (since SDK contract 0.3).** `signIn`, `verifySignUp`,
`signInWithCode` and `confirmPasswordReset` can answer `200 {"status":"mfa_required","mfa_token"}`
instead of a Session when the user has TOTP on. Nothing is stored; the SDK returns the token and
the app asks for a code, then `verifyMfa({mfaToken, code})` → `POST /v1/client/sign_in/mfa
{"mfa_token","code"}` → Session (code = 6-digit TOTP or a recovery code; the challenge lives 5
minutes and allows 5 attempts). Signed-in users manage TOTP with Bearer access token:
`POST /v1/client/mfa/totp/setup` → `{secret, otpauth_url}`, `POST /v1/client/mfa/totp/enable
{code}` → `{recovery_codes}`, `POST /v1/client/mfa/totp/disable {code}` → 204.

Rules:
- Store the refresh token in the platform's secure storage (Keychain, Android Keystore /
  EncryptedSharedPreferences, `localStorage` only when the developer opts in; memory by default
  in browsers).
- Only one refresh may run at a time; concurrent `getToken()` calls share it (refresh tokens
  rotate, so a second parallel refresh would be detected as reuse and end the session).
- On `401 invalid_refresh_token` clear the session and report signed out.
- Expose a change listener (`onChange(cb)` / stream / delegate) fired on sign-in, refresh and
  sign-out.
- `country` is an ISO 3166-1 alpha-2 code and is required at sign-up.

## 2. Server part (backend) — API key and token verification

### verifyToken(token, options) → claims

- Fetch the JWKS from `https://api.foxlogin.app/.well-known/jwks.json` (option `jwksUrl`),
  cache it (default 1 hour), refetch once on an unknown `kid`.
- Algorithms **EdDSA (Ed25519)** and, since contract 0.10, **ML-DSA-44** (FIPS 204, JOSE per
  RFC 9964; JWK `kty: "AKP"`, public key in `pub`, 1,312 bytes; signature 2,420 bytes over
  `base64url(header).base64url(payload)`, pure ML-DSA with an empty context). Reject anything
  else (`alg: none`, HS256, RS256…).
- **Pick the key by the token's `kid`**, then refuse the token unless its `alg` equals the
  algorithm of that key and the key has that algorithm's shape (`OKP`/`Ed25519`/`x`, or
  `AKP`/`ML-DSA-44`/`pub`). A token never chooses the algorithm it is checked with. A token
  without `kid` is refused.
- An SDK whose language has no maintained ML-DSA implementation (or whose runtime lacks it)
  **fails closed**: an ML-DSA-44 token is `invalid_token` with a message that says ML-DSA-44 is
  not available. It never skips the signature check. ML-DSA is never hand-written in an SDK.
- Check `iss == "https://api.foxlogin.app"`, `exp` (with 60 s leeway), optional
  `applicationId` must equal claim `app`.
- Claims: `iss`, `sub` (user id), `rgn` (`EU`/`TR`), `app`, `sid`, `labels` (object; each value a string or a list of strings, see **Labels**), `iat`, `exp`.
  Since contract 0.10 also, all optional: `amr` (array of `pwd`, `otp`, `sms`, `google`,
  `passkey`, `totp`, `recovery`, `mfa`), `auth_time` (Unix seconds; moved by a step-up, kept by a
  refresh), `mfa` (bool, missing = false), `mfa_time`, and `email` + `email_verified` when the
  application turns `token.email_claims` on. Verifiers accept tokens without them.

### Management client — `Authorization: Bearer sk_live_…` or `fk_live_…`

Pass a secret key (`sk_live_…`) for one application, or an organization API key (`fk_live_…`)
for all applications.

| Key | Format | Reaches |
|---|---|---|
| Secret key | `sk_live_<region>_<random>` | the Management API for its own application only, limited by the key's role (`admin`, `editor`, `viewer`); several per application; env var `FOXLOGIN_SECRET_KEY` |
| Organization API key | `fk_live_<random>` | every application of the organization, including `applications.create`, limited by its scopes |

The admin client takes either key through its existing API key option (an idiomatic `secretKey`
alias is allowed) and sends it unchanged as `Authorization: Bearer <key>`. A key that starts with
neither `sk_` nor `fk_` fails before any request with `invalid_api_key`, message "Use a secret
key (sk_live_…) or an organization API key (fk_live_…)." The SDK does not check roles or the
application; the API answers `403 secret_key_not_allowed` (for example `applications.create`
with a secret key), `403 missing_scope`, or `404 not_found` for another application.

| Method | HTTP |
|---|---|
| `applications.create({name, region, sector?, userCountries?, countryRestriction?})` | `POST /v1/applications` → 201 |
| `applications.list()` | `GET /v1/applications` → `{"data": [...]}` |
| `applications.get(appId)` | `GET /v1/applications/{appId}` |
| `users.create(appId, {email, country, name?, labels?, password?, emailVerified?})` | `POST /v1/applications/{appId}/users` → 201, `409 email_exists` (`details.user_id`) |
| `users.get(appId, userId)` | `GET /v1/applications/{appId}/users/{userId}` |

Errors → the same `FoxLoginError`. `503` responses carry `Retry-After`. With a secret key,
`applications.list()` returns only its own application.

## Since SDK contract 0.10

All additions; nothing above changes its meaning. Names are the JavaScript ones.

### Client

| Method | HTTP | Notes |
|---|---|---|
| `startSignUp({email, country})` | `POST /v1/client/sign_up/start` | `202 verification_sent`; host of the country's region, follows one `409 wrong_region` |
| `checkSignUpCode({email, code})` | `POST /v1/client/sign_up/code` | `200 {"status":"code_valid"}`; the host that sent the code |
| `completeSignUp({email, code, password, name?, profile?})` | `POST /v1/client/sign_up/complete` | Session |
| `startPasswordReset({email, redirectUrl?})` | `POST /v1/client/password_reset` | body `redirect_url`; `code_sent` or `link_sent` |
| `checkPasswordResetLink({token})` | `POST /v1/client/password_reset/link/check` | host of the region in the token (`prt_tr_…`); `{"status":"valid"}` |
| `confirmPasswordResetLink({token, password})` | `POST /v1/client/password_reset/link/confirm` | sign-in result |
| `stepUp({password} or {code, factor?})` | `POST /v1/client/step_up` (Bearer) | `factor` (`totp`, `sms`) is sent only when given; returns `auth_time`, `amr`, `mfa`; the SDK replaces the stored access token and its expiry, keeps the refresh token |
| `lookupInvitation({token})` | `POST /v1/client/invitations/lookup` | host of the region in the token (`fit_tr_…`), follows one `wrong_region` |
| `acceptInvitation({token, password?, name?, profile?})` | `POST /v1/client/invitations/accept` | sign-in result |
| `oauthSignInUrl({provider, redirectUri, state?, country?})` | `GET /v1/oauth/{provider}/start` | `google`, `microsoft`, `github`, `apple`; the return is handled like Google's |
| `sendMagicLink({email, redirectUri, codeChallenge?})` | `POST /v1/client/sign_in/magic_link` | body `redirect_uri`, `code_challenge`; `202 link_sent`. The SDK makes a PKCE verifier (S256, as `createPkce`), keeps it where the page the link opens can read it (browser: `localStorage`; otherwise the instance) for 15 minutes after the last request, reuses it when asked again, and sends its challenge. With `codeChallenge` the application keeps the verifier and the SDK stores nothing |
| `signInWithMagicLink({token, region?, codeVerifier?})` | `POST /v1/client/sign_in/magic_link/verify` | `fox_magic` and `fox_region` of the link; body `token` and, when the SDK has one, `code_verifier`; no state check. `400 link_other_browser` is returned as the result `{status: "link_other_browser"}`, not raised: the link stays usable. A sign-in result forgets the kept verifier |
| `signInWithMagicLinkCode({email, code, codeVerifier?})` | `POST /v1/client/sign_in/magic_link/code` | host of the address; body `email`, `code`, `code_verifier`; sign-in result. Without a live verifier the SDK raises `magic_link_not_started` (status 0) and sends nothing. `400 invalid_code`, `429 too_many_wrong_codes` with `Retry-After` |
| `handleRedirect(url)` with `fox_status=link_required` | — | result `{status: "link_required", ticket, region}` from `fox_ticket` and `fox_region`; nothing is called. `completeGoogleSignUp` returns the same result when `/v1/client/oauth/complete` answers `{"status":"link_required","ticket","region"}` |
| `sendLinkCode({ticket, region?})` | `POST /v1/client/oauth/link/start` | host of `region`; body `ticket`; `202 code_sent` |
| `linkAccount({ticket, region?, code?})` | `POST /v1/client/oauth/link` | host of `region`; with `code`: body `ticket`, `code`, no `Authorization`. Without: body `ticket` and the access token of the current session as Bearer (`signed_out` raised locally when there is none; `403 not_this_account`). Sign-in result |
| `signInWithIdToken({provider, idToken, nonce, country?, profile?, name?})` | `POST /v1/client/oauth/native` | entry host; body `provider` (`google` or `apple`, else `invalid_provider` status 0 locally), `id_token`, `nonce` (the raw value), `country`, `profile`, `name` (trimmed, Apple's first-time name). Sign-in result, `{status: "country_required", ticket}` (finish with `completeGoogleSignUp`) or `{status: "link_required", ticket, region}`. `401 invalid_id_token`, `409 nonce_used`, `422 provider_not_configured` / `provider_disabled` / `email_not_verified`. Helper `createNativeNonce()` → `{raw, hashed}`: 32 random bytes as base64url, `hashed` = lowercase hex SHA-256 of `raw`, which the app gives the provider |
| `sendStepUpSmsCode()` | `POST /v1/client/mfa/sms/send` (Bearer) | the code for `stepUp({code, factor: "sms"})` |
| `getProfile()` | `GET /v1/client/profile` (Bearer) | User plus `has_password` and `two_factor` = `{enabled, factors, totp, sms, passkeys, required, passed}` |
| `changePassword({currentPassword?, newPassword})` | `POST /v1/client/password` (Bearer) | body `current_password` (only when given), `new_password`; `{"status":"password_changed","sessions_revoked"}` → `{sessionsRevoked}`. On `401 invalid_token` the SDK clears its stored session |
| `listSessions()` | `GET /v1/client/sessions` (Bearer) | `{"data": [OwnSession]}`; OwnSession = `{id, current, method, ip, user_agent, created_at, last_active_at, expires_at}` |
| `revokeSession({id})` | `DELETE /v1/client/sessions/{id}` (Bearer) | `204`; when `id` is the stored session's own id the SDK clears its stored session (no sign-out call) |
| `revokeOtherSessions()` | `POST /v1/client/sessions/revoke_others` (Bearer) | `{"revoked": n}` |
| `sendMfaSmsCode({mfaToken})` | `POST /v1/client/sign_in/mfa/sms` | then `verifyMfa({mfaToken, code, factor: "sms"})` (`factor` is sent only when given) |
| `setupSmsMfa({phone, mfaToken?})`, `enableSmsMfa({code, mfaToken?})` | `POST /v1/client/mfa/sms/setup`, `…/enable` | Bearer, or `mfa_token` in the body during `mfa_setup_required`; enable with `mfa_token` also returns the session |
| `sendSmsMfaCode()`, `removeSmsMfa({code})` | `POST /v1/client/mfa/sms/send`, `…/remove` | Bearer |
| `startPasskeyRegistration()`, `finishPasskeyRegistration({passkeyToken, credential, name?})` | `POST /v1/client/passkeys/register/start`, `…/finish` | Bearer; `{passkey_token, options, expires_in}` then the Passkey |
| `listPasskeys()`, `renamePasskey({id, name})`, `deletePasskey({id})` | `GET /v1/client/passkeys`, `PATCH`/`DELETE /v1/client/passkeys/{id}` | Bearer |
| `startPasskeySignIn()`, `finishPasskeySignIn({passkeyToken, credential})` | `POST /v1/client/sign_in/passkey`, `…/verify` | no email; entry host; Session |
| `startPasskeyMfa({mfaToken})`, `finishPasskeyMfa({mfaToken, passkeyToken, credential})` | `POST /v1/client/sign_in/mfa/passkey`, `…/verify` | when `factors` has `passkey` |
| `hostedSignInUrl({redirectUri, state, codeChallenge, locale?, page?})` | `GET /hosted/sign-in` (`sign-up`, `reset-password`) | `code_challenge_method=S256`; `createPkce()` makes the verifier (43-128 unreserved characters) and its challenge |
| `exchangeHostedCode({code, codeVerifier, redirectUri, region?})` | `POST /v1/client/hosted/token` on the host of `fox_region` | body `code`, `code_verifier`, `redirect_uri`; the SDK compares `state` first where it keeps it |
| `hostedSignOutUrl({redirectUri, state?, locale?})` | `GET /hosted/sign-out` on the session's region host | `session_id` of the current session |

`mfa_required` and `mfa_setup_required` may carry `factors` (`totp`, `sms`, `passkey`). SDKs for
platforms with a WebAuthn API may add helpers that run the prompt (`registerPasskey`,
`signInWithPasskey`, `verifyMfaWithPasskey`); the others expose only the start/finish pairs and the
application passes the platform's credential JSON through.

**Refusals with facts.** `refusalOf(error)` (or the platform's typed equivalent) turns these
error codes into a typed value and returns nothing for every other error:

| Code | Status | Facts |
|---|---|---|
| `sign_ups_paused` | 403 | — |
| `reauthentication_required` | 403 | `maxAgeSeconds` (`details.max_age_seconds`, 600 when missing), `secondFactor` (`details.second_factor`) |
| `second_factor_not_passed` | 403 | — (from the dashboard's API) |
| `mfa_locked`, `too_many_wrong_codes`, `sms_limit_reached` | 429 | `retryAfter` (seconds, from `Retry-After`; null when missing) |

### Management client

| Method | HTTP |
|---|---|
| `users.batch(appId, ids)` | `POST /v1/applications/{appId}/users/batch` → `{data, not_found, regions_unavailable, partial}` |
| `users.listPasskeys(appId, userId)`, `users.deletePasskey(appId, userId, passkeyId)` | `GET …/users/{userId}/passkeys`, `DELETE …/passkeys/{passkeyId}` |
| `invitations.create(appId, input)`, `.bulk`, `.list`, `.get`, `.revoke`, `.resend` | `POST`/`GET …/invitations`, `POST …/invitations/bulk`, `GET …/invitations/{id}`, `POST …/{id}/revoke`, `POST …/{id}/resend` |
| `providers.list(appId)`, `.get(appId, provider)`, `.update(appId, provider, input)` | `GET …/providers`, `GET`/`PUT …/providers/{provider}` |

### Server helper

`requireFreshAuth(claims, {maxAge?, mfa?, mfaMaxAge?})` raises `step_up_required` (status 403,
`details.factor` `password` or `mfa`) unless `auth_time` / `mfa` / `mfa_time` are recent enough.

## Framework bindings

SDKs for languages with popular web frameworks ship thin bindings in the same package, one
import each, with the framework as an optional dependency; the core entry points never load
them. JS: `foxlogin/react`, `foxlogin/next` + `foxlogin/next/client`, `foxlogin/vue`,
`foxlogin/svelte`, `foxlogin/express`, `foxlogin/hono`, `foxlogin/fastify`.

- **UI bindings** expose the client and its state `{status, isLoaded, isSignedIn, user}` with
  `status` `loading` → `signed_in` | `signed_out`. `loading` lasts until the stored session has
  been read and is the only state while rendering on a server (no session leaks between
  requests, server and client markup match). A token refresh that does not change the user is
  not a state change. No access to `window` (or the platform's equivalent) at import time.
  Components that show or hide UI by state (`SignedIn`, `SignedOut`, `Protect`) are UI only;
  the data is protected on the server.
- **Server bindings** read the access token from `Authorization: Bearer <token>`, else from the
  cookie `foxlogin_token` (name configurable, cookie reading can be turned off), verify it with
  `verifyToken` (same options), attach the claims to the request (`foxUser` where the framework
  has request state) and answer `401 {"error": {"code", "message"}}` (`signed_out` without a
  token, `invalid_token`, `wrong_application`) unless the route is optional. No secret key.
- **Cookie transport** (frameworks that render on the server, e.g. Next.js): a route handler
  takes the access token only from `Authorization: Bearer` (never from a cookie or form field),
  verifies it and sets it as an `HttpOnly; SameSite=Lax; Path=/` cookie, `Secure` except in
  development, `Max-Age` = the token's remaining lifetime; `DELETE` clears it. Both answer
  `{signedIn, changed}`, `changed` meaning the server now sees another user or session (or
  none). The client binding posts the token after sign-in and each refresh and deletes the
  cookie on sign-out. The refresh token never leaves the client's storage. A request
  authenticated by the cookie with an unsafe method must come from the same site (`Origin`,
  else `Sec-Fetch-Site`), unless turned off (`403 cross_site_request`).
- **Route protection** (middleware / proxy): a path list or predicate; signed-out page
  requests are redirected to a same-site sign-in path with `redirect_url`, API paths get 401.
- Server bindings work wherever `verifyToken` works; for JS that includes Edge runtimes (Web
  Crypto only, no Node APIs).

## Since SDK contract 0.12: flexible sign-in identifiers

A user signs in with an email, a phone number (E.164) or a username; an account may have no
email. Source of truth: the server design `flexible-identifier-progress.md` ("Client API
contract", "Requirements status", "Token claims", "Owner/admin management", "Labels", "Owner
decisions 2026-12-13"). **Breaking** where marked. Names below are the JavaScript ones; other
SDKs use the same names in their own case style (`set_labels`, `SetLabels`, …) and the same
operation names (discovery `operations` keys), so every SDK sends the same request.

### Models

- **User** (breaking): `email` is nullable. New: `phone` (nullable, E.164), `phone_verified`
  (bool), `username` (nullable), `identifiers` (list, when sent), `frozen` (bool, when sent), and
  on the Management API `identifier_change` (a pending change summary, an opaque object).
  `email_verified` stays. SDKs parse a user without `phone` / `username` / `identifiers` (older
  servers) without failing.
- **Identifier**: `{id, kind: "email"|"phone"|"username", value, verified (bool), verified_at
  (RFC 3339 or null), primary (bool), source: "user"|"owner"|"social"|"import"|"guest",
  state: "active"|"pending"|"quarantined", created_at?}`. Unknown `kind` / `source` / `state`
  values pass through as strings.
- **Claims**: `email` / `email_verified` are absent when the user has no email. New, optional:
  `phone_number`, `phone_number_verified`, `preferred_username` (application setting
  `token.identifier_claims`), and `req` (list of strings): a restricted requirements token.
- **App info** (`GET /v1/client/app`): `label_groups` is gone. New `identifiers` =
  `{email, phone, username: "off"|"optional"|"required", default_calling_code: string|null}`
  (older servers may also send `guest`; SDKs ignore it) and `sign_in.sms`. User field modes are
  `off|optional|required`; `on` is read as `optional`. `email` is a key of `user_fields.fields`.
  A custom field may carry `off_since` (RFC 3339 or null).
- **Sign-in outcome** (breaking: a new case): besides `signed_in`, `mfa_required`,
  `mfa_setup_required`, a sign-in may answer `status: "requirements"`. On the wire it is a token
  pair plus `{status: "requirements", requirements: [...], details: {fields: [...],
  identifiers: [...], verify: [{id, kind, value}]}, requirements_token, expires_in, user?}`.
  `requirements` values: `data_required`, `verification_required`, `mfa_setup_required` (a pure
  "set up 2FA" keeps the old `mfa_setup_required` answer). SDK result:
  `{status: "requirements", requirements, details, requirementsToken, expiresIn, user?}`.

### Requirements rule (all SDKs)

- A `requirements` answer is **never stored as a session** (no stored refresh/access token, no
  signed-in state, no change event as signed in). The SDK keeps the requirements token (and the
  refresh token of that pair) in memory and exposes the pending result (`fox.requirements`).
- The requirements token is sent as Bearer only by: `getProfile`, `updateProfile`, the identifier
  calls (add / verify), and `completeRequirements()` → `POST /v1/client/requirements/complete`
  (Bearer requirements token) → sign-in outcome (full session, `mfa_setup_required`, or
  `requirements` again). A `403 requirements_pending` answer with `details.requirements` /
  `details.details` updates the pending result and is returned as a `requirements` result. On
  `401` the SDK may renew the requirements token once with its refresh token
  (`POST /v1/client/token`) and retry.
- A second step (`verifyMfa`, passkey MFA, enrolment with `mfaToken`) or a refresh that answers
  with a restricted pair: the SDK does not store it, drops any stored session, keeps the
  requirements and raises `403 requirements_pending` (a refresh reports signed out instead).
- **Server side**: `verifyToken` and every server binding/middleware refuse a token whose `req`
  claim is a non-empty list with `403 requirements_pending` (`details.requirements`), after the
  signature and claim checks. Such a token is never "signed in"; optional-auth middlewares treat
  it as no user.

### Client (publishable key)

| Method | Operation | HTTP | Notes |
|---|---|---|---|
| `signIn({identifier, password})` | `client.sign_in` | `POST /v1/client/sign_in` | `{email, password}` keeps working. |
| `signUp({email?, phone?, username?, password?, country, name?, profile?})` | `client.sign_up` | `POST /v1/client/sign_up` | At least one identifier (`missing_identifier`, status 0, sent nothing). `202 {status: "verification_sent", channel: "email"|"phone"}` with email or phone (code to the email if present, else SMS), else a sign-in outcome (username only). **No `labels`** (server: `400 labels_not_allowed`). Bad top-level phone: `invalid_phone`. |
| `verifySignUp({email | phone | identifier, code})` | `client.sign_up.verify` | `POST /v1/client/sign_up/verify` | Sign-in outcome. |
| `startSignUp({email | phone | identifier, country})` | `client.sign_up.start` | `POST /v1/client/sign_up/start` | `202 verification_sent` (+ `channel`). |
| `checkSignUpCode({email | phone | identifier, code})` | `client.sign_up.code` | `POST /v1/client/sign_up/code` | `{status: "code_valid"}`. |
| `completeSignUp({email | phone | identifier, code, password?, username?, name?, profile?, country?})` or `{username, country, password?}` | `client.sign_up.complete` | `POST /v1/client/sign_up/complete` | Username only: no code, `country` required. |
| `sendSignInCode({identifier})` | `client.sign_in.code` | `POST /v1/client/sign_in/code` | `202 code_sent`; email code or SMS by kind. `{email}` keeps the old `client.sign_in.email_code`. |
| `verifySignInCode({identifier, code})` | `client.sign_in.code.verify` | `POST /v1/client/sign_in/code/verify` | Sign-in outcome. |
| `startPasswordReset({identifier} | {email}, redirectUrl?)` | `client.password_reset` | `POST /v1/client/password_reset` | Phone → SMS code. |
| `confirmPasswordReset({identifier | email, code, password})` | `client.password_reset.confirm` | `POST /v1/client/password_reset/confirm` | |
| `locate({identifier} | {email} | {phone} | {username})` | `client.locate` | `POST /v1/client/locate` | |
| `hostForIdentifier(typed)` | — | (locate) | Classifies with the sign-in box rule, locates that kind, caches per value. |
| `completeRequirements()` | `client.requirements.complete` | `POST /v1/client/requirements/complete` | Bearer requirements token; see the rule above. |
| `listIdentifiers()` | `client.identifiers.list` | `GET /v1/client/identifiers` | `{identifiers, factors: {totp, passkey, recovery_codes}, frozen}`. |
| `startIdentifierChange({action, kind, identifierId?, value?})` | `client.identifiers.changes.create` | `POST /v1/client/identifiers/changes` | Body `{action: "add"|"change"|"delete", kind, identifier_id?, value?}` → `201 {change: {id, action, kind, steps: [{step: "factor"|"new_code", done}], factors, expires_at}}`; SDK returns `change`. Email / phone add or change: `factor` then `new_code` (code to the new value once the factor is done); delete or username: `factor` only. No code to the old value. Guest's first email/phone or a required kind the account lacks: `new_code` only. |
| `submitOldCode(changeId, code)` | `client.identifiers.changes.old_code` | `POST /v1/client/identifiers/changes/{change_id}/old_code` | `{code}`. **Deprecated**: only legacy changes started before 2026-12-15 carry an `old_code` step. |
| `passkeyOptionsForChange(changeId)` | `client.identifiers.changes.passkey.options` | `POST /v1/client/identifiers/changes/{change_id}/passkey/options` | `{passkey_token, options}`. |
| `submitFactor(changeId, {totp} | {recoveryCode} | {passkeyToken, credential})` | `client.identifiers.changes.factor` | `POST /v1/client/identifiers/changes/{change_id}/factor` | Body `{totp}` / `{recovery_code}` / `{passkey_token, credential}`. SMS / email codes never count. |
| `confirmIdentifierChange(changeId, {code?})` | `client.identifiers.changes.confirm` | `POST /v1/client/identifiers/changes/{change_id}/confirm` | `{user, identifiers}`; the SDK updates its stored user. |
| `resendIdentifierChangeCode(changeId)` | `client.identifiers.changes.resend` | `POST /v1/client/identifiers/changes/{change_id}/resend` | |
| `cancelIdentifierChange(changeId)` | `client.identifiers.changes.cancel` | `DELETE /v1/client/identifiers/changes/{change_id}` | |
| `makeIdentifierPrimary(identifierId)` | `client.identifiers.primary` | `POST /v1/client/identifiers/{identifier_id}/primary` | |
| `disputeIdentifierChange({token})` | `client.identifiers.dispute` | `POST /v1/client/identifiers/dispute` | No Bearer (from the notice link); freezes. |
| `restoreIdentifierDispute(disputeId, factor)` | `client.identifiers.disputes.restore` | `POST /v1/client/identifiers/disputes/{dispute_id}/restore` | Bearer + strong factor body as `submitFactor`. |

Identifier calls use the full session's access token, else the pending requirements token.
**Sign-in box rule** (`identifierKind(typed, defaultCallingCode)`, same as the server's
`fox_shared::identifiers::kind_of`): trim; contains `@` → email; else drop spaces, `-`, `(`, `)`,
`.`: `+` and digits → phone; with a `default_calling_code` and 6+ digits → phone (`00…` →
`+…`, else `+<code>` + the digits without one leading `0`); otherwise username.

### Management client (secret key)

| Method | Operation | HTTP | Notes |
|---|---|---|---|
| `users.create(appId, {email?, phone?, username?, country, name?, labels?, password?, emailVerified?, phoneVerified?, profile?})` | `users.create` | `POST /v1/applications/{app_id}/users` | **Breaking**: `email` optional; at least one identifier (`missing_identifier` locally). `409 email_exists` / `identifier_taken`. `{username, password, country}` alone is a guest account made by the tenant's server (the special guest sign-up was removed 2026-12-16). |
| `users.list(appId, {…, emailVerified?, phoneVerified?})` | `users.list` | `GET /v1/applications/{app_id}/users` | Query `email_verified=false`, `phone_verified=false`. |
| `users.update(appId, userId, {name?, profile?})` | `users.update` | `PATCH /v1/applications/{app_id}/users/{user_id}` | Identifiers cannot change here: `409 identifier_change_required`. |
| `users.setLabels(appId, userId, labels)` | `users.labels.set` | `PUT /v1/applications/{app_id}/users/{user_id}/labels` | Body = the labels object; replaces all; returns the labels. The way to give a user a label they chose in your app (README recipe "Let users choose a label"). |
| `users.identifiers.list(appId, userId)` | `users.identifiers.list` | `GET …/users/{user_id}/identifiers` | |
| `users.identifiers.add(appId, userId, {kind, value, primary?})` | `users.identifiers.create` | `POST …/users/{user_id}/identifiers` | Owner-set values start unverified (`source: owner`). |
| `users.identifiers.update(appId, userId, identifierId, {value?, primary?})` | `users.identifiers.update` | `PATCH …/users/{user_id}/identifiers/{identifier_id}` | |
| `users.identifiers.delete(appId, userId, identifierId)` | `users.identifiers.delete` | `DELETE …/users/{user_id}/identifiers/{identifier_id}` | `409 last_identifier` / `required_identifier`. |
| `users.unfreeze(appId, userId)` | `users.unfreeze` | `POST …/users/{user_id}/unfreeze` | |
| `links.verify(token, {expectEmail?, expectUserId?})` | `links.verify` | `POST /v1/links/verify` | Body `{token, expect_email?, expect_user_id?}` → `{valid, user_id, identifier}`, or `410 link_stale`. |

The owner identifier calls and `unfreeze` may answer `202 {status: "approval_requested", request}`
(a dashboard Support member's call waiting for an owner/admin): return it as a result, not an error.

### Error codes

Expose them as constants (`ErrorCodes` / an enum) and pass them through as the error's `code`:

| Code | Status | Notes |
|---|---|---|
| `strong_factor_required` | 403 | `details.factors` (`totp`, `passkey`, `recovery_code`); `refusalOf` → `{code, factors}` |
| `link_stale` | 410 | ask for a new link |
| `requirements_pending` | 403 | `details.requirements`; `refusalOf` → `{code, requirements}` |
| `identifier_taken` | 409 | |
| `identifier_change_required` | 409 | Management API `users.update`; `details.field`. The owner uses `users.identifiers` (no codes, no 2FA). |
| `identifier_change_2fa_required` | 409 | End-user `updateProfile` changing email / phone / username; `details.field`, `details.factors` (strong factors the account has; empty = set one up first), `details.steps` (`["factor", "new_code"]`). Use the identifier change flow. |
| `last_identifier`, `required_identifier` | 409 | |
| `identifiers_frozen` | 423 | `refusalOf` → `{code}` |
| `labels_not_allowed` | 400 | sign-up with labels |
| `missing_identifier` | 400 | also raised locally (status 0) before sending |
| `plan_limit` | 402 | |
| `custom_field_not_deletable` | 422 | |
| `invalid_phone`, `invalid_username` | 400 | |

## Packaging

- License MIT, README with install + 10-line quick start (client and server), CHANGELOG, CI
  running the tests.
- Tests must not need the live service: verify tokens signed with a locally generated Ed25519
  key, and mock HTTP for the client/management calls.
- Version 0.1.0.
