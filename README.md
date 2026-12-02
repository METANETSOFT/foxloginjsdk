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
