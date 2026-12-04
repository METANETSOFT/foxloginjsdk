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
// claims.sub = user id, claims.rgn = "TR", claims.labels = { store: "…" }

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

`verifyToken` accepts only EdDSA (Ed25519) tokens issued by `https://api.foxlogin.app`, caches
the public keys for an hour and refetches them when it sees a new key id.

## Errors

Every failure throws `FoxLoginError` with `status`, `code` (`invalid_credentials`,
`invalid_code`, `rate_limited`, `email_exists`, `country_not_allowed`, …), `message`,
`retryable` and `retryAfter` (seconds).

## Other languages

Python, Go, PHP, Java, .NET, Ruby, Rust, Swift, Kotlin and Dart SDKs follow the same contract:
see [SDK-SPEC.md](SDK-SPEC.md).

## License

MIT © METANETSOFT
