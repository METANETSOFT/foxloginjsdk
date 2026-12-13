# foxlogin

Official JavaScript / TypeScript SDK for [Fox Login](https://foxlogin.app): hosted login where
each user's data is stored in their own region (EU or Türkiye).

```sh
npm install foxlogin
```

Works in browsers and Node.js 20+. ESM, typed.

## Two entry points: frontend and server

| Import | Runs in | Key | What it has |
|---|---|---|---|
| `foxlogin/frontend` | browser, app | publishable `pk_live_…` | `FoxLoginFrontend`: sign-up, sign-in (password, email code), password reset, second step with a code, tokens, profile, sessions |
| `foxlogin/frontend/<feature>` | browser, app | publishable | one feature each, see below |
| `foxlogin/server` | your backend only | secret `sk_live_…` | `FoxLoginServer` (Management API), `verifyToken` |
| `foxlogin/react`, `/next`, `/vue`, `/svelte`, `/express`, `/hono`, `/fastify` | your framework | publishable on the client; none on the server | bindings, see [Frameworks](#frameworks) |

Each feature is a module of functions that take the client as their first argument. Import
only the ones the application uses; a bundler leaves the others out (`sideEffects: false`):

| Module | Functions |
|---|---|
| `foxlogin/frontend/social` | `signInWithGoogle`, `signInWithProvider` (Microsoft, GitHub, Apple), `handleRedirect`, `completeGoogleSignUp`, `sendLinkCode`, `linkAccount` |
| `foxlogin/frontend/magic-link` | `sendMagicLink`, `handleMagicLinkRedirect`, `signInWithMagicLink`, `signInWithMagicLinkCode` |
| `foxlogin/frontend/passkeys` | `signInWithPasskey`, `registerPasskey`, `listPasskeys`, `renamePasskey`, `deletePasskey`, `verifyMfaWithPasskey` |
| `foxlogin/frontend/mfa` | `setupTotp`, `enableTotp`, `disableTotp`, `setupSmsMfa`, `enableSmsMfa`, `sendMfaSmsCode`, `removeSmsMfa`, `setupEmailMfa`, `enableEmailMfa`, `sendMfaEmailCode`, `sendEmailMfaCode`, `removeEmailMfa`, `stepUp`, `sendStepUpSmsCode` |
| `foxlogin/frontend/sms` | `sendSmsCode`, `signInWithSms` |
| `foxlogin/frontend/hosted` | `signInWithHostedPage`, `handleHostedRedirect`, `hostedSignOutUrl`, … |
| `foxlogin/frontend/invitations` | `lookupInvitation`, `acceptInvitation` |

```ts
// Browser
import { FoxLoginFrontend } from "foxlogin/frontend";
import { signInWithGoogle, handleRedirect } from "foxlogin/frontend/social";

const fox = new FoxLoginFrontend({ publishableKey: "pk_live_eu_…" });
await fox.signIn({ identifier, password });
signInWithGoogle(fox, { redirectUri: "https://your.app/auth/callback" });
// on /auth/callback:
await handleRedirect(fox);
```

```ts
// Backend
import { FoxLoginServer, verifyToken } from "foxlogin/server";

const claims = await verifyToken(bearer, { applicationId: "app_…" });
const fox = new FoxLoginServer({ secretKey: process.env.FOXLOGIN_SECRET_KEY! });
const user = await fox.users.get("app_…", claims.sub);
```

`FoxLogin` (from `foxlogin` or `foxlogin/frontend/all`) is `FoxLoginFrontend` with every
feature as a method, `fox.registerPasskey()` instead of `registerPasskey(fox)`. The examples
below use it; each method has the same-named function in the module above. `FoxLoginAdmin`
is the same class as `FoxLoginServer`.

## In the browser or app: sign users in

```ts
import { FoxLogin } from "foxlogin";

// The region comes from the key: pk_live_tr_… talks to tr.auth.foxlogin.app.
const fox = new FoxLogin({ publishableKey: "pk_live_tr_…" });

await fox.signUp({ email, password, country: "TR", name }); // always { status: "verification_sent" }
await fox.verifySignUp({ email, code });                   // 6-digit code from the email

const r = await fox.signIn({ email, password });
if (r.status === "mfa_required") {
  await fox.verifyMfa({ mfaToken: r.mfaToken, code: totpCodeFromUser });
}
fox.onChange((s) => console.log(s.status));

// Send this to your backend; it refreshes itself before it expires.
const token = await fox.getToken();
await fetch("/api/orders", { headers: { authorization: `Bearer ${token}` } });

await fox.signOut();
```

Sessions live in memory by default. To keep users signed in across reloads, pass
`storage: localStorageStorage()` (or your own `SessionStorage`).

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
every call after sign-in (refresh, sign-out, profile, password, sessions, 2FA, step-up,
passkeys, SMS) to the region the account lives in. Your code is the same for every user. For
your own calls to the end-user API, `await fox.accountHost()` is that region's host.

### Sign in with a username

When the application lets users sign in with their username (`sign_in.username`, see
`getAppConfig()`), pass what the user typed as `identifier`: an email address or a username.

```ts
const cfg = await fox.getAppConfig();
const label = cfg.sign_in.username ? "Email or username" : "Email";
const r = await fox.signIn({ identifier: typed, password }); // signIn({ email, password }) works as before
```

The SDK finds the region of an address (it has an `@`) or, with `sign_in.username` on, of the
username, and signs in there. A wrong or unknown username answers like a wrong password
(`401 invalid_credentials`). `await fox.locate({ username })` (or `{ email }`, `{ phone }`)
returns `{ region, host }` for your own calls.

### Check input before sending

```ts
import { isValidEmail, isValidPhone, normalizePhone, isValidUsername } from "foxlogin";

isValidEmail("ayse@anka.com.tr");        // true
normalizePhone("+90 532 123 45 67");     // "+905321234567" (the country code is required)
isValidPhone("0532 123 45 67");          // false
await fox.checkAvailability({ field: "username", value: "ece" }); // { available: true, … }
```

`checkAvailability` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts.

### Sign in with Google

```ts
// On your sign-in page (the redirect URI must be listed under Redirect URLs in the dashboard):
fox.signInWithGoogle({ redirectUri: "https://your.app/auth/callback" });

// On https://your.app/auth/callback:
const r = await fox.handleRedirect();      // null when the URL is not a Fox Login return
if (r?.status === "country_required") {
  await fox.completeGoogleSignUp({ ticket: r.ticket, country: "TR" }); // ask the user first
} else if (r?.status === "profile_required") {
  // The application requires fields Google doesn't give (r.fields, e.g. ["username"]).
  // Ask for them (and the country when r.country is null); fix errors and send again.
  await fox.completeGoogleSignUp({ ticket: r.ticket, country: r.country ?? "TR", profile: { username: "ada" } });
} else if (r?.status === "mfa_required") {
  await fox.verifyMfa({ mfaToken: r.mfaToken, code });
}
```

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code
is the same in both cases.

### Microsoft, GitHub and Apple

```ts
// Turn the provider on first (dashboard, or FoxLoginAdmin.providers.update).
fox.signInWithProvider({ provider: "github", redirectUri: "https://your.app/auth/callback" });
// The callback page is the same as for Google: await fox.handleRedirect()
```

### Magic link

```ts
await fox.sendMagicLink({ email, redirectUri: "https://your.app/auth/callback" }); // { status: "link_sent" }
// On the callback page:
const r = await fox.handleRedirect();
if (r?.status === "link_other_browser") {
  // The link is fine, but this browser did not ask for it. Show: "Open the link in the
  // browser where you asked for it, or enter the six-digit code from the same email there."
}
// In the browser that asked, when the email was opened on another device:
await fox.signInWithMagicLinkCode({ email, code: "482913" });
```

A link only signs in the browser that asked for it (PKCE, S256). `sendMagicLink` makes the
verifier, keeps it in `localStorage` for 15 minutes (the tab the email opens can read it) and
sends its challenge; `handleRedirect` sends the verifier back. Outside a browser the client
instance keeps it. To keep it yourself, pass `codeChallenge` from `createPkce()` to
`sendMagicLink` and `codeVerifier` to `signInWithMagicLink` / `signInWithMagicLinkCode`.

### A social sign-in for an address that already has an account

When the provider account's email belongs to an existing user that it is not linked to,
nobody is signed in and `handleRedirect` resolves to `link_required`. The person shows the
existing account is theirs in one of two ways:

```ts
const r = await fox.handleRedirect();
if (r?.status === "link_required") {
  // 1. A code to the address of the existing account:
  await fox.sendLinkCode({ ticket: r.ticket, region: r.region });   // { status: "code_sent" }
  await fox.linkAccount({ ticket: r.ticket, region: r.region, code }); // signed in, linked
  // 2. Or, when this browser is already signed in to that account, the session is the proof:
  await fox.linkAccount({ ticket: r.ticket, region: r.region });
}
```

A wrong code throws `invalid_code` and the ticket stays usable (15 minutes, 5 tries per code,
3 codes); a session of another user throws `not_this_account`.

### Passkeys

```ts
// Signed in: add a passkey (the browser shows its prompt).
await fox.registerPasskey({ name: "MacBook" });
const passkeys = await fox.listPasskeys();
await fox.renamePasskey({ id: passkeys[0].id, name: "Work laptop" });
await fox.deletePasskey({ id: passkeys[0].id });

// Sign in with a passkey: no email, no password.
const r = await fox.signInWithPasskey();

// A passkey as the second step after a password:
const step = await fox.signIn({ email, password });
if (step.status === "mfa_required" && step.factors?.includes("passkey")) {
  await fox.verifyMfaWithPasskey({ mfaToken: step.mfaToken });
}
```

Passkeys need the application's passkey settings (dashboard › Login settings) and a browser
with WebAuthn; elsewhere these calls throw `passkeys_unsupported`. Without a browser, use the
pairs `startPasskeySignIn` / `finishPasskeySignIn` (and `…Registration`, `…Mfa`) and pass the
credential JSON yourself.

### Hosted sign-in pages

Fox Login can serve the sign-in, sign-up and reset pages for you.

```ts
// Sends the browser to the hosted page with a random state and a PKCE challenge (S256).
await fox.signInWithHostedPage({ redirectUri: "https://your.app/auth/callback" });

// On https://your.app/auth/callback: checks the state, then exchanges the one-time code
// on the region the user is stored in.
const r = await fox.handleHostedRedirect(); // null when the URL has no code

// Sign out through the hosted page:
location.assign(await fox.hostedSignOutUrl({ redirectUri: "https://your.app/" }));
```

Outside a browser, build the URL with `createPkce()` and `hostedSignInUrl(…)`, compare `state`
yourself and call `exchangeHostedCode({ code, codeVerifier, redirectUri, region })`.

### Sign-up in steps

```ts
await fox.startSignUp({ email, country: "TR" });          // emails a code; no account yet
await fox.checkSignUpCode({ email, code });                // optional: confirm before the password
await fox.completeSignUp({ email, code, password, name }); // creates the account, signed in
```

### Invitations

```ts
// The emailed link opens your page with ?fox_invitation=<token>.
const inv = await fox.lookupInvitation({ token });  // who is invited, by whom, fields to fill in
await fox.acceptInvitation({ token, password });    // creates the account, signed in
```

### Password reset by link

```ts
// Application setting password_reset.method = "link": the email links to your reset page.
await fox.startPasswordReset({ email, redirectUrl: "https://your.app/reset" }); // { status: "link_sent" }
// On https://your.app/reset?reset_token=…
await fox.checkPasswordResetLink({ token });               // throws invalid_reset_token when expired
await fox.confirmPasswordResetLink({ token, password });   // signed in
```

### Confirm it is still the user (step-up)

```ts
await fox.stepUp({ password });      // or { code } from the authenticator app
const token = await fox.getToken();  // carries a fresh auth_time

// With the phone as the second factor:
await fox.sendStepUpSmsCode();                 // { status: "code_sent" }
await fox.stepUp({ code, factor: "sms" });
```

### Sign in with an SMS code

```ts
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
await fox.sendSmsCode({ phone: "+905321234567" });
const r = await fox.signInWithSms({ phone: "+905321234567", code });
```

### Only some countries (IP check)

```ts
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
const ip = await fox.checkIp(); // { country: "US", signUpAllowed: false, signInAllowed: true, ipCheck: true }
if (!ip.signUpAllowed) showMessage("Sign-up is not available in your country.");
// The server refuses anyway with FoxLoginError code "ip_country_not_allowed" (403).
```

### Two-factor authentication

```ts
// The signed-in user turns 2FA on in their settings:
const { otpauthUrl } = await fox.setupTotp();          // show as a QR code
const { recoveryCodes } = await fox.enableTotp({ code }); // first code from the app; show the codes once
await fox.disableTotp({ code });

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
// sets it up during sign-in, before getting a session.
const r = await fox.signIn({ email, password });
if (r.status === "mfa_setup_required") {
  const { otpauthUrl } = await fox.setupTotp({ mfaToken: r.mfaToken });
  const { user, recoveryCodes } = await fox.enableTotp({ code, mfaToken: r.mfaToken }); // signed in
}
```

`recoveryCodes` is empty when the application turned recovery codes off.

A phone can be the second factor too (application setting `mfa.sms`):

```ts
await fox.setupSmsMfa({ phone: "+905321234567" });   // sends a code
await fox.enableSmsMfa({ code });
// At sign-in, when r.factors includes "sms":
await fox.sendMfaSmsCode({ mfaToken: r.mfaToken });
await fox.verifyMfa({ mfaToken: r.mfaToken, code, factor: "sms" });
```

So can a code to the user's verified email address (application setting `mfa.email`, off by
default). It is weaker than an authenticator app (the mailbox also resets the password) and is
offered only after a password or SMS first step, never after an email code or sign-in link:

```ts
await fox.setupEmailMfa();                   // sends a code to the verified address
await fox.enableEmailMfa({ code });
// At sign-in, when r.factors includes "email":
await fox.sendMfaEmailCode({ mfaToken: r.mfaToken });
await fox.verifyMfa({ mfaToken: r.mfaToken, code, factor: "email" });
// Step-up and removal: a code from sendEmailMfaCode()
await fox.sendEmailMfaCode();
await fox.stepUp({ code, factor: "email" });
```

### Sign-up fields

```ts
const app = await fox.getAppConfig();     // sign-in methods and user fields of the application
// app.user_fields.fields.username.mode === "required" → show a required username input
await fox.signUp({ email, password, country: "TR", name, profile: { username: "ayse", plan: "pro" } });
```

### Users edit their profile

```ts
const me = await fox.getProfile();
await fox.updateProfile({ name: "Ece", profile: { username: "ece" } }); // only "user can edit" fields
```

### Account security: password, sessions, two-factor status

```ts
const me = await fox.getProfile();
me.has_password;                 // false for an account that only signs in with a provider, a code or a passkey
me.two_factor;                   // { enabled, factors: ["totp", "passkey"], totp, sms, passkeys: 2, required, passed }

await fox.changePassword({ currentPassword, newPassword });  // { sessionsRevoked: 2 }: other sessions end, this one stays
await fox.changePassword({ newPassword });                   // an account without a password; needs a recent sign-in or stepUp

const sessions = await fox.listSessions();   // [{ id, current, method, ip, user_agent, created_at, last_active_at, expires_at }]
await fox.revokeSession({ id });             // ending the current one signs out here too
await fox.revokeOtherSessions();             // { revoked: 3 }
```

`changePassword` throws `current_password_required`, `invalid_credentials` (wrong current
password; the fifth wrong try in 24 hours ends the session and the client signs out),
`weak_password`, or `reauthentication_required`.

## On your server: check tokens and manage users

```ts
import { verifyToken, FoxLoginAdmin } from "foxlogin/server";

const claims = await verifyToken(bearerToken, { applicationId: "app_…" });
// claims.sub = user id, claims.rgn = "TR", claims.labels = { store: "…", roles: ["…"] } (a string or a list of strings)

// A secret key (sk_live_…) belongs to one application. Copy it from the application's API keys tab.
const fox = new FoxLoginAdmin({ secretKey: process.env.FOXLOGIN_SECRET_KEY! });
const u = await fox.users.create("app_…", { email: "mehmet@anka.com.tr", country: "TR" });
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (`fk_live_…`, page "API keys" in the dashboard):

```ts
const org = new FoxLoginAdmin({ apiKey: process.env.FOXLOGIN_API_KEY! });
const app = await org.applications.create({ name: "Anka Market", region: "TR" });
```

Keep both keys on your server. Never ship them to a browser or app.

`verifyToken` accepts tokens issued by the deployment's issuer (`https://api.foxlogin.app`) and signed with EdDSA
(Ed25519) or ML-DSA-44 (the post-quantum algorithm an application can choose with `token_alg`).
It picks the public key by the token's `kid`, refuses a token whose `alg` is not that key's
algorithm, caches the keys for an hour and fetches them again when it sees a new key id.

The claims also say how the user authenticated: `amr` (for example `["pwd", "totp", "mfa"]`),
`auth_time`, `mfa`, `mfa_time`, and `email` / `email_verified` when the application puts them
in the token. Before a sensitive action:

```ts
import { requireFreshAuth } from "foxlogin/server";

requireFreshAuth(claims, { maxAge: 300 });            // signed in or stepped up in the last 5 minutes
requireFreshAuth(claims, { mfa: true, mfaMaxAge: 300 }); // and a second factor
// Throws FoxLoginError "step_up_required" (403): the client calls fox.stepUp(…) and retries.
```

More of the Management API:

```ts
const { data, not_found } = await fox.users.batch("app_…", ["usr_tr_312", "usr_eu_9a41c2"]);
await fox.invitations.create("app_…", { email: "deniz@example.com", country: "TR", redirectUrl: "https://your.app/auth/callback" });
await fox.invitations.bulk("app_…", { emails: ["a@example.com", "b@example.com"], country: "TR" });
await fox.invitations.revoke("app_…", "inv_tr_…");
await fox.providers.update("app_…", "github", { enabled: true, credentials: { clientId: "…", clientSecret: process.env.GITHUB_CLIENT_SECRET! } });
await fox.users.deletePasskey("app_…", "usr_…", "psk_…");
await fox.applications.update("app_…", { sign_in: { username: true } }); // needs the username user field on
await org.applications.create({ name: "Kuantum", region: "EU", tokenAlg: "ML-DSA-44" }); // EdDSA by default
```

`verifyToken` is the way to check tokens: it runs locally and is fast. For a platform that
cannot check an algorithm itself, Fox Login can check a token for you (scope `users:read`):

```ts
const { valid, alg, claims } = await fox.tokens.verify("app_…", bearerToken); // 401 invalid_token otherwise
```

**Server only.** Never call `tokens.verify` (or anything else of `FoxLoginAdmin`) from a browser
or an app: a request carrying `Origin` or `Sec-Fetch-Site` is refused with
`403 secret_key_in_browser`, and a key that was ever in front-end code must be rolled. Like
`verifyToken`, it does not tell whether the session was revoked.

### AI agents

An AI agent can open a Fox Login account by itself: point it at the MCP server
`https://api.foxlogin.app/mcp` (tool `create_account`, no key needed). With the organization
key it gets, the link a person opens to claim that organization:

```ts
const { claim_url } = await org.organization.claimLink(); // 409 already_claimed, 404 not_agent_account
```

## Frameworks

The framework bindings are in the same package, one subpath each. Each framework is an optional
peer dependency: install it as usual, nothing else. The core entry points do not load them.

| Import | For | What it has |
|---|---|---|
| `foxlogin/react` | React 18+, React Native | `FoxLoginProvider`, `useFoxLogin`, `useAuth`, `useUser`, `SignedIn`, `SignedOut`, `Protect`, `withAuth` |
| `foxlogin/next/client` | Next.js, client components | everything of `foxlogin/react` (marked `"use client"`), `FoxLoginSessionSync` |
| `foxlogin/next` | Next.js, server side (App Router) | `auth`, `requireAuth`, `getSession`, `withSession`, `foxLoginProxy`, `sessionRoute` |
| `foxlogin/express` | Express 4, 5 | `requireAuth`, `optionalAuth` (`req.foxUser`) |
| `foxlogin/hono` | Hono 4 (Workers, Deno, Bun, Node) | `requireAuth`, `optionalAuth` (`c.var.foxUser`) |
| `foxlogin/fastify` | Fastify 4, 5 | plugin `foxLogin` (`app.foxAuth`, `request.foxUser`), `requireAuth`, `optionalAuth` |
| `foxlogin/vue` | Vue 3.3+ | plugin `createFoxLogin`, `useFoxLogin`, `useAuth`, `useUser` |
| `foxlogin/svelte` | Svelte 3–5, SvelteKit | `foxLoginStores` (`auth`, `user`, `isSignedIn`) |

The UI bindings show the state `loading` until the stored session has been read, and always
while rendering on a server, so server and client markup match. They never touch `window` on
import. The server bindings read the access token from `Authorization: Bearer …`, else from the
`foxlogin_token` cookie (`cookieName` changes it, `false` reads the header only), verify it
with `verifyToken` (same options, e.g. `applicationId`), and answer 401
`{ "error": { "code", "message" } }` without a valid one. None of them needs the secret key.

### React

```tsx
import { FoxLoginProvider, useAuth, useFoxLogin, SignedIn, SignedOut, Protect } from "foxlogin/react";
import type { FoxLogin } from "foxlogin";

<FoxLoginProvider options={{ publishableKey: "pk_live_eu_…" }}>   {/* or client={fox} */}
  <SignedOut><SignInForm /></SignedOut>
  <SignedIn><Account /></SignedIn>
  <Protect fallback={<p>Sign in first</p>} condition={(u) => u.email_verified}><Billing /></Protect>
</FoxLoginProvider>

function Account() {
  const { user, getToken, signOut } = useAuth();   // status: "loading" | "signed_in" | "signed_out"
  const fox = useFoxLogin<FoxLogin>();             // the client: fox.registerPasskey(), …
  const loadOrders = async () => fetch("/api/orders", { headers: { authorization: `Bearer ${await getToken()}` } });
  return <button onClick={signOut}>Sign out {user?.email}</button>;
}
```

`<Protect>` and `withAuth(Component)` only hide UI. Check the token on the server.

### Next.js (App Router)

The access token reaches the server in one of two ways, and the helpers read both (the header first):

1. **`Authorization: Bearer`** on your own `fetch` calls to Route Handlers (`await getToken()`).
   Nothing else to set up.
2. **An httpOnly cookie**, for Server Components and Server Actions, which only see cookies.
   `<FoxLoginSessionSync>` posts the access token to a Route Handler after sign-in and after
   every refresh; the handler verifies it and sets it as `foxlogin_token` (`HttpOnly`, `Secure`
   except in development, `SameSite=Lax`, `Path=/`, expiring with the token). Sign-out clears it.
   Only the short-lived access token is in the cookie, never the refresh token, which stays in
   the client's `storage`.

```tsx
// app/api/foxlogin/session/route.ts
import { sessionRoute } from "foxlogin/next";
export const { POST, DELETE } = sessionRoute({ applicationId: "app_…" });

// app/providers.tsx
"use client";
import { useRouter } from "next/navigation";
import { FoxLoginProvider, FoxLoginSessionSync } from "foxlogin/next/client";
export function Providers({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  return (
    <FoxLoginProvider options={{ publishableKey: process.env.NEXT_PUBLIC_FOXLOGIN_KEY! }}>
      <FoxLoginSessionSync onChange={() => router.refresh()} />
      {children}
    </FoxLoginProvider>
  );
}

// app/dashboard/page.tsx (Server Component); the same in a Server Action
import { requireAuth } from "foxlogin/next";
export default async function Page() {
  const session = await requireAuth({ applicationId: "app_…", redirectTo: "/sign-in" });
  return <p>Hello {session.sub}</p>;
}

// app/api/orders/route.ts
import { withSession } from "foxlogin/next";
export const GET = withSession(async (req, { session }) => Response.json(await ordersOf(session.sub)), { applicationId: "app_…" });

// proxy.ts (Next.js 16; middleware.ts before, the Edge runtime works)
import { foxLoginProxy } from "foxlogin/next";
export const proxy = foxLoginProxy({ protect: ["/dashboard"], signInUrl: "/sign-in", applicationId: "app_…" });
export const config = { matcher: ["/((?!_next/|favicon.ico).*)"] };
```

- `auth()` returns the claims or null; `getSession(req)` the same for a `Request`.
- A request authenticated by the cookie with a method other than GET/HEAD/OPTIONS must come
  from the same site (`Origin`, else `Sec-Fetch-Site`), against cross-site request forgery
  (`checkOrigin: false` turns this off). Server Actions also have Next.js's own check.
- The proxy redirects page requests to `signInUrl?redirect_url=…` and answers 401 for `/api/…`;
  it is the first gate only: load data with `auth()` / `withSession` anyway.
- The cookie lives as long as the access token. A tab that is open refreshes it; after a long
  absence the first server render is signed out until the client has refreshed the session and
  `onChange` re-renders. With the default in-memory `storage` the client session (and so the
  cookie) ends on reload; pass a persistent `storage` to keep users signed in.
- Verification uses Web Crypto only (EdDSA through `jose`, ML-DSA-44 in plain JavaScript), so
  every helper runs on the Node.js and Edge runtimes. An ML-DSA-44 token makes a cookie of about
  3.5 KB, under the 4 KB browser limit.

### Express, Hono, Fastify

```ts
import { requireAuth } from "foxlogin/express";
app.get("/api/me", requireAuth({ applicationId: "app_…" }), (req, res) => res.json({ id: req.foxUser!.sub }));
```

```ts
import { requireAuth } from "foxlogin/hono";
app.use("/api/*", requireAuth({ applicationId: "app_…" }));
app.get("/api/me", (c) => c.json({ id: c.var.foxUser.sub }));
// Cloudflare Workers (no process.env): options from the bindings
app.use("/api/*", requireAuth((c) => ({ applicationId: "app_…", discoveryUrl: c.env.FOXLOGIN_BASE_URL })));
```

```ts
import { foxLogin } from "foxlogin/fastify";
await app.register(foxLogin, { applicationId: "app_…" });
app.get("/api/me", { preHandler: app.foxAuth }, async (req) => ({ id: req.foxUser!.sub }));
```

`optionalAuth` goes on without a token (`foxUser` null). For a sensitive action add
`requireFreshAuth(req.foxUser, { maxAge: 300 })` (re-exported by each module).

### Vue

```ts
import { createFoxLogin, useAuth } from "foxlogin/vue";
app.use(createFoxLogin({ publishableKey: "pk_live_eu_…" }));   // or createFoxLogin(fox)

// in setup():
const { isSignedIn, user, getToken, signOut } = useAuth();   // computed refs + functions
```

### Svelte / SvelteKit

```ts
// src/lib/auth.ts
import { FoxLoginFrontend } from "foxlogin/frontend";
import { foxLoginStores } from "foxlogin/svelte";
export const fox = new FoxLoginFrontend({ publishableKey: "pk_live_eu_…" });
export const { auth, user, isSignedIn } = foxLoginStores(fox);
```

```svelte
{#if $auth.status === "signed_in"}Hello {$user?.email}{:else if $auth.isLoaded}<SignIn />{/if}
```

The stores keep the Svelte store contract without importing `svelte`.

## Hosts and paths: the discovery document

The SDK does not hard-code where Fox Login's servers are. On first use it reads the
deployment's discovery document, `GET /.well-known/foxlogin-configuration` (which regions exist,
their hosts, the key sets, and the method, path and kind of server of every operation), and
sends every call where the document says. A region or path added after this package was
released is used without updating it.

- **Cache.** The document is kept in memory (and, in the browser client, in the session
  `storage`) for its `max-age` (5 minutes); after that calls use the copy while it is
  revalidated in the background. On a server the SDK sends `If-None-Match` (a `304` keeps the
  copy); in a browser it lets the browser's HTTP cache revalidate (`If-None-Match` would need a
  CORS preflight).
- **Fallback.** When Fox Login cannot be reached, or answers something that is not a usable
  document, calls go on with the last good copy, and without one with the built-in hosts and
  paths (today's). Discovery never fails a sign-in by itself.
- **Host check.** A document is used only when every host in it is `https` on `foxlogin.app`
  or a name under it. Anything else (a tampered or misconfigured document) is ignored and the
  last good copy stays in use.
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and every client
  (`FoxLogin`, `FoxLoginAdmin`, `verifyToken`) reads the discovery document there and uses its
  region hosts, management API and key sets, with no code change. It is read from `process.env`
  (Node, Bun, Deno); in a browser pass `discoveryUrl` instead. An explicit `baseUrl` or
  `discoveryUrl` option wins over the variable.
- **Override (tests, self-hosting, staging).** `baseUrl` (client) / `baseUrl` (admin) reads the
  document from that host and trusts that host name; `discoveryUrl` reads it from another
  address; `allowedHosts: ["auth.example.com", "http://localhost:8081"]` lets the document name
  other hosts. `http` is accepted only for `localhost`, `127.0.0.1` and `::1`, and only when
  allowed this way. `regionHosts` still pins a region's host.

```ts
const fox = new FoxLogin({ publishableKey: "pk_live_eu_…", baseUrl: "http://localhost:8081" });
const doc = await fox.getDiscovery(); // the document in use (or the built-ins)

// Any operation by its name (operationId in the API reference), also one newer than the package:
await fox.request("client.sessions.list");                                 // signed-in user's region
const url = await fox.operationUrl("oauth.start", { params: { provider: "github" } }); // a page to open

const admin = new FoxLoginAdmin({ secretKey: process.env.FOXLOGIN_SECRET_KEY! });
await admin.request("users.sessions.revoke_all", { params: { app_id: "app_…", user_id: "usr_…" } });
```

`request` fills the `{name}` placeholders of the path from `params` (URL-encoded), adds `query`,
sends `body` as JSON and throws `FoxLoginError` like the typed methods. `verifyToken` uses the
document too: the key sets of every region (`jwks_uris`) and its `issuer`; `jwksUrl`, `jwks` and
`issuer` still override them.

## Errors

Every failure throws `FoxLoginError` with `status`, `code` (`invalid_credentials`,
`invalid_code`, `rate_limited`, `email_exists`, `country_not_allowed`, …), `message`,
`retryable` and `retryAfter` (seconds).

`refusalOf(e)` gives the refusals a screen usually has its own text for as a typed value, and
`null` for everything else:

```ts
import { refusalOf } from "foxlogin";

try {
  await fox.registerPasskey();
} catch (e) {
  const r = refusalOf(e);
  switch (r?.code) {
    case "reauthentication_required": // r.secondFactor, r.maxAgeSeconds → ask, stepUp, repeat
    case "second_factor_not_passed":  // sign in again with the second step
    case "sign_ups_paused":           // the application takes no new users right now
    case "mfa_locked":                // r.retryAfter seconds
    case "too_many_wrong_codes":      // r.retryAfter seconds
    case "sms_limit_reached":         // r.retryAfter seconds (to the next day)
      break;
    default:
      throw e;
  }
}
```

## Other languages

Python, Go, PHP, Java, .NET, Ruby, Rust, Swift, Kotlin and Dart SDKs follow the same contract:
see [SDK-SPEC.md](SDK-SPEC.md).

## License

MIT © METANETSOFT
