# foxlogin

Official JavaScript / TypeScript SDK for [Fox Login](https://foxlogin.app): hosted login where
each user's data is stored in their own region (EU or Türkiye).

```sh
npm install foxlogin
```

Works in browsers and Node.js 20+. ESM, typed.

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
session calls (refresh, sign-out, 2FA, profile) to the user's region. Your code is the same
for every user.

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
// On the callback page (also when the link opens on another device):
const r = await fox.handleRedirect();
```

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

`verifyToken` accepts tokens issued by `https://api.foxlogin.app` and signed with EdDSA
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
```

## Errors

Every failure throws `FoxLoginError` with `status`, `code` (`invalid_credentials`,
`invalid_code`, `rate_limited`, `email_exists`, `country_not_allowed`, …), `message`,
`retryable` and `retryAfter` (seconds).

## Other languages

Python, Go, PHP, Java, .NET, Ruby, Rust, Swift, Kotlin and Dart SDKs follow the same contract:
see [SDK-SPEC.md](SDK-SPEC.md).

## License

MIT © METANETSOFT
