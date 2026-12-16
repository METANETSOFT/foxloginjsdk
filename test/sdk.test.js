import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPair, exportJWK, SignJWT, createLocalJWKSet } from "jose";
import { FoxLogin, FoxLoginError, regionFromPublishableKey, isValidEmail, isValidPhone, isValidUsername, normalizePhone } from "../dist/index.js";
import { verifyToken, FoxLoginAdmin } from "../dist/server.js";

const user = { id: "usr_eu_1", region: "EU", email: "a@b.com", email_verified: true, name: null, country: "DE", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };
const pair = (n) => ({ session_id: "ses_1", access_token: `at${n}`, refresh_token: `rt${n}`, token_type: "Bearer", expires_in: 600 });

function mockFetch(routes) {
  const calls = [];
  const fn = async (url, init) => {
    if (new URL(url).pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 }); // a server without discovery: the built-ins
    const path = new URL(url).pathname;
    calls.push({ url, path, init, body: init.body ? JSON.parse(init.body) : undefined });
    const r = routes[path];
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const { status = 200, body, headers } = typeof r === "function" ? await r(calls.at(-1)) : r;
    return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
  };
  fn.calls = calls;
  return fn;
}

test("region comes from the publishable key", () => {
  assert.equal(regionFromPublishableKey("pk_live_tr_abc"), "tr");
  assert.equal(new FoxLogin({ publishableKey: "pk_live_eu_x" }).baseUrl, "https://eu.auth.foxlogin.app");
  assert.throws(() => regionFromPublishableKey("pk_live_abc"), FoxLoginError);
});

test("a server number after the region (usr_eu1_…) is read as the region (eu), like usr_eu_…", () => {
  assert.equal(regionFromPublishableKey("pk_live_eu1_abc"), "eu");
  assert.equal(new FoxLogin({ publishableKey: "pk_live_eu1_x" }).baseUrl, "https://eu.auth.foxlogin.app");
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x" });
  assert.equal(fox.accountRegion({ user: { id: "usr_eu1_8f2c91a7" }, access_token: "opaque" }), "EU");
  assert.equal(fox.accountRegion({ user: { id: "usr_tr12_8f2c91a7" }, access_token: "opaque" }), "TR");
  assert.equal(fox.accountRegion({ user: { id: "usr_eu_8f2c91a7" }, access_token: "opaque" }), "EU");
  assert.equal(fox.accountRegion({ user: { id: "usr_1x_8f2c91a7" }, access_token: "opaque" }), null);
});

// fox-operations#3976: cross-tab session coordination. `localStorage` is shared between "tabs"
// (two clients backed by the same Map), as it is between real browser tabs of one origin.
function sharedLocalStorage() {
  const m = new Map();
  return { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), remove: (k) => void m.delete(k) };
}

test("cross-tab: signOut in one client is reflected in another sharing the same storage (BroadcastChannel)", async () => {
  const f = mockFetch({ "/v1/client/sign_in": { body: { user, ...pair(1) } }, "/v1/client/sign_out": { status: 204 } });
  const storage = sharedLocalStorage();
  // BroadcastChannel/the `storage` event are browser-only (`inBrowser()` gates the channel):
  // a bare `document` stand-in is enough to turn them on, as the SDK's own browser detection
  // only checks for its presence.
  globalThis.document = {};
  try {
    const tabA = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage });
    await tabA.signIn({ email: "a@b.com", password: "pw" });
    // tabB is created (and reads the already-signed-in session from the shared storage) only
    // after tabA has a session, exactly as a second browser tab opened after sign-in would.
    const tabB = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage });
    await tabB.ready();
    assert.equal(tabB.state.status, "signed_in", "tabB started already signed in, from shared storage");
    const seenB = [];
    tabB.onChange((s) => seenB.push(s.status));
    await tabA.signOut();
    // The channel message is delivered asynchronously (later under load): wait for it, up to 2 s.
    for (let waited = 0; seenB.length === 0 && waited < 2000; waited += 10) await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(seenB, ["signed_out"], "tabB's in-memory session was cleared by tabA's sign-out broadcast");
    tabA.channel?.close();
    tabB.channel?.close();
  } finally {
    delete globalThis.document;
  }
});

test("refresh() is coordinated with navigator.locks when present: a second client sharing storage re-reads the current refresh token instead of sending a stale (already-rotated) one", async () => {
  let refreshes = 0;
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1), expires_in: 30 } },
    "/v1/client/token": () => {
      refreshes += 1;
      return { body: pair(refreshes + 1) };
    },
  });
  const storage = sharedLocalStorage();
  const tabA = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage });
  await tabA.signIn({ email: "a@b.com", password: "pw" });
  await tabA.refresh();
  assert.equal(refreshes, 1);
  // A second client reads the already-rotated session from shared storage. Racing both
  // clients' forced refreshes through the same named lock (Web Locks are keyed by name across
  // a whole origin, which two instances in one Node process share identically to two real
  // browser tabs) means the second to run always re-reads storage before it sends its refresh
  // token, so neither can send the refresh token the other already rotated away — the bug
  // this fixes (rotation makes a stale concurrent refresh end the session with 401).
  const tabB = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage });
  await tabB.ready();
  const [tokenA, tokenB] = await Promise.all([tabA.lockedRefresh(), tabB.lockedRefresh()]);
  assert.ok(tokenA && tokenB, "both callers got a token: neither lost its session to the other's rotation");
  assert.equal(refreshes, 3, "1 initial + 2 serialized-by-the-lock refreshes; no lost race, no stray fourth retry");
});

test("sign-in stores the session and sends the publishable key", async () => {
  const f = mockFetch({ "/v1/client/sign_in": { body: { user, ...pair(1) } } });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  const states = [];
  fox.onChange((s) => states.push(s.status));
  assert.equal((await fox.signIn({ email: "a@b.com", password: "pw" })).user.id, "usr_eu_1");
  assert.equal(f.calls[0].init.headers["x-fox-publishable-key"], "pk_live_eu_x");
  assert.equal(await fox.getToken(), "at1");
  assert.deepEqual(states, ["signed_in"]);
});

test("concurrent getToken calls share one refresh", async () => {
  let n = 1;
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1), expires_in: 30 } },
    "/v1/client/token": async () => {
      await new Promise((r) => setTimeout(r, 20));
      n += 1;
      return { body: pair(n) };
    },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signIn({ email: "a@b.com", password: "pw" });
  const tokens = await Promise.all([fox.getToken(), fox.getToken(), fox.getToken()]);
  assert.deepEqual(tokens, ["at2", "at2", "at2"]);
  assert.equal(f.calls.filter((c) => c.path === "/v1/client/token").length, 1);
});

test("invalid refresh token signs out", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1), expires_in: 1 } },
    "/v1/client/token": { status: 401, body: { error: { code: "invalid_refresh_token", message: "x" } } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.equal(await fox.getToken(), null);
  assert.equal(fox.state.status, "signed_out");
});

test("errors carry code, status and Retry-After", async () => {
  const f = mockFetch({ "/v1/client/sign_in": { status: 429, headers: { "retry-after": "60" }, body: { error: { code: "rate_limited", message: "slow", retryable: true } } } });
  const fox = new FoxLogin({ publishableKey: "pk_live_tr_x", fetch: f });
  await assert.rejects(fox.signIn({ email: "a@b.com", password: "pw" }), (e) => e instanceof FoxLoginError && e.code === "rate_limited" && e.retryAfter === 60 && e.status === 429);
});

test("verifyToken accepts EdDSA tokens from the key set and rejects others", async () => {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "eu-v1", alg: "EdDSA", use: "sig" };
  const keys = createLocalJWKSet({ keys: [jwk] });
  const now = Math.floor(Date.now() / 1000);
  const sign = (claims, iss = "https://api.foxlogin.app") =>
    new SignJWT(claims).setProtectedHeader({ alg: "EdDSA", kid: "eu-v1" }).setIssuer(iss).setIssuedAt(now).setExpirationTime(now + 600).setSubject("usr_eu_1").sign(privateKey);
  const token = await sign({ rgn: "EU", app: "app_1", aud: "app_1", sid: "ses_1", labels: {} });
  const claims = await verifyToken(token, { keys, applicationId: "app_1" });
  assert.equal(claims.sub, "usr_eu_1");
  await assert.rejects(verifyToken(token, { keys, applicationId: "app_other" }), (e) => e.code === "wrong_application");
  await assert.rejects(verifyToken(await sign({}, "https://evil.example"), { keys, applicationId: "app_1" }), (e) => e.code === "invalid_token");
  const none = `${Buffer.from(JSON.stringify({ alg: "none", kid: "eu-v1" })).toString("base64url")}.${Buffer.from(JSON.stringify({ sub: "x", iss: "https://api.foxlogin.app", exp: now + 600 })).toString("base64url")}.`;
  await assert.rejects(verifyToken(none, { keys, applicationId: "app_1" }), (e) => e.code === "invalid_token");
});

// fox-operations#3960: every application in a region signs with the same key, so a token
// minted by one application must not verify for another by default.
test("verifyToken requires applicationId by default and rejects cross-tenant tokens", async () => {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const jwk = { ...(await exportJWK(publicKey)), kid: "eu-v1", alg: "EdDSA", use: "sig" };
  const keys = createLocalJWKSet({ keys: [jwk] });
  const now = Math.floor(Date.now() / 1000);
  const sign = (claims) =>
    new SignJWT(claims).setProtectedHeader({ alg: "EdDSA", kid: "eu-v1" }).setIssuer("https://api.foxlogin.app").setIssuedAt(now).setExpirationTime(now + 600).setSubject("usr_eu_1").sign(privateKey);
  // A free account on the attacker's own application, with a spoofed admin label.
  const attackerToken = await sign({ rgn: "EU", app: "app_attacker", aud: "app_attacker", sid: "ses_1", labels: { role: "admin" } });

  // No applicationId and no multiApp opt-in: refused outright, not silently accepted.
  await assert.rejects(verifyToken(attackerToken, { keys }), (e) => e.code === "missing_application_id");
  // The victim's backend checks its own application id: refused.
  await assert.rejects(verifyToken(attackerToken, { keys, applicationId: "app_victim" }), (e) => e.code === "wrong_application");
  // The attacker's own application accepts its own token (expected, not a vulnerability).
  const claims = await verifyToken(attackerToken, { keys, applicationId: "app_attacker" });
  assert.equal(claims.sub, "usr_eu_1");
  // A legitimate internal multi-app backend may opt out explicitly and compare itself.
  const multiAppClaims = await verifyToken(attackerToken, { keys, multiApp: true });
  assert.equal(multiAppClaims.aud, "app_attacker");

  // A token signed before `aud` existed still verifies, falling back to `app`.
  const legacyToken = await sign({ rgn: "EU", app: "app_legacy", sid: "ses_2", labels: {} });
  const legacy = await verifyToken(legacyToken, { keys, applicationId: "app_legacy" });
  assert.equal(legacy.sub, "usr_eu_1");
  await assert.rejects(verifyToken(legacyToken, { keys, applicationId: "app_other" }), (e) => e.code === "wrong_application");
});

test("admin client sends the API key and maps 409", async () => {
  const f = mockFetch({
    "/v1/applications/app_1/users": (c) =>
      c.body.email === "dup@b.com"
        ? { status: 409, body: { error: { code: "email_exists", message: "exists", details: { user_id: "usr_eu_9" } } } }
        : { status: 201, body: user },
  });
  const admin = new FoxLoginAdmin({ apiKey: "fk_live_x", fetch: f, baseUrl: "https://api.test" });
  assert.equal((await admin.users.create("app_1", { email: "a@b.com", country: "DE" })).id, "usr_eu_1");
  assert.equal(f.calls[0].init.headers.authorization, "Bearer fk_live_x");
  await assert.rejects(admin.users.create("app_1", { email: "dup@b.com", country: "DE" }), (e) => e.code === "email_exists" && e.details.user_id === "usr_eu_9");
});

test("admin client accepts a secret key and rejects other keys", async () => {
  const f = mockFetch({ "/v1/applications/app_1/users/usr_eu_1": { body: user } });
  const admin = new FoxLoginAdmin({ apiKey: "sk_live_eu_x", fetch: f, baseUrl: "https://api.test" });
  assert.equal((await admin.users.get("app_1", "usr_eu_1")).id, "usr_eu_1");
  assert.equal(f.calls[0].init.headers.authorization, "Bearer sk_live_eu_x");
  const viaAlias = new FoxLoginAdmin({ secretKey: "sk_live_eu_y", fetch: f, baseUrl: "https://api.test" });
  await viaAlias.users.get("app_1", "usr_eu_1");
  assert.equal(f.calls[1].init.headers.authorization, "Bearer sk_live_eu_y");
  const invalid = (e) => e instanceof FoxLoginError && e.code === "invalid_api_key" && e.message.includes("sk_live_");
  assert.throws(() => new FoxLoginAdmin({ apiKey: "pk_live_eu_x" }), invalid);
  assert.throws(() => new FoxLoginAdmin({ secretKey: "pk_live_eu_x" }), invalid);
  assert.throws(() => new FoxLoginAdmin({}), invalid);
});

test("passwordless and reset calls hit the right paths and store the session", async () => {
  const f = mockFetch({
    "/v1/client/sign_in/email_code": { status: 202, body: { status: "code_sent" } },
    "/v1/client/sign_in/email_code/verify": { body: { user, ...pair(7) } },
    "/v1/client/password_reset": { status: 202, body: { status: "code_sent" } },
    "/v1/client/password_reset/confirm": { body: { user, ...pair(8) } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_tr_x", fetch: f });
  assert.deepEqual(await fox.sendSignInCode({ email: "a@b.com" }), { status: "code_sent" });
  await fox.signInWithCode({ email: "a@b.com", code: "123456" });
  assert.equal(await fox.getToken(), "at7");
  assert.deepEqual(await fox.startPasswordReset({ email: "a@b.com" }), { status: "code_sent" });
  await fox.confirmPasswordReset({ email: "a@b.com", code: "654321", password: "new-password" });
  assert.equal(await fox.getToken(), "at8");
  assert.equal(new URL(f.calls[0].url).host, "tr.auth.foxlogin.app");
});

test("mfa_required is returned, nothing is stored, and verifyMfa finishes the sign-in", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { status: "mfa_required", mfa_token: "mfa_abc" } },
    "/v1/client/sign_in/mfa": (c) => ({ body: c.body.mfa_token === "mfa_abc" && c.body.code === "123456" ? { user, ...pair(9) } : {} }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  const r = await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(r, { status: "mfa_required", mfaToken: "mfa_abc" });
  assert.equal(fox.state.status, "signed_out");
  assert.equal((await fox.verifyMfa({ mfaToken: r.mfaToken, code: "123456" })).id, "usr_eu_1");
  assert.equal(await fox.getToken(), "at9");
});

test("google: start URL, redirect handling with state check, country step", async () => {
  const store = new Map();
  globalThis.sessionStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  let assigned = "";
  globalThis.location = { assign: (u) => (assigned = u), href: "" };
  const f = mockFetch({
    "/v1/client/oauth/token": (c) => ({ body: c.body.code === "fx1" ? { user, ...pair(7) } : {} }),
    "/v1/client/oauth/complete": { body: { user: { ...user, country: "TR" }, ...pair(8) } },
    "/v1/client/app": { body: { id: "app_1", name: "A", region: "EU", sign_in: { password: true, email_code: false }, providers: { google: { enabled: true } }, user_fields: { fields: {}, custom: [] }, country_restriction: { mode: "all", countries: [] } } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  const challenge = "d".repeat(43); // PKCE-shaped (fox-operations#3966): base64url, 43 chars
  const url = new URL(fox.googleSignInUrl({ redirectUri: "https://a.example/cb", country: "TR", state: "s1", codeChallenge: challenge }));
  assert.equal(url.origin + url.pathname, "https://eu.auth.foxlogin.app/v1/oauth/google/start");
  assert.equal(url.searchParams.get("publishable_key"), "pk_live_eu_x");
  await fox.signInWithGoogle({ redirectUri: "https://a.example/cb" });
  const state = new URL(assigned).searchParams.get("state");
  assert.ok(state && state.length >= 16);
  assert.equal(await fox.handleRedirect("https://a.example/cb"), null);
  await assert.rejects(fox.handleRedirect(`https://a.example/cb?fox_code=fx1&state=other`), (e) => e.code === "invalid_state");
  await fox.signInWithGoogle({ redirectUri: "https://a.example/cb" });
  const s2 = new URL(assigned).searchParams.get("state");
  const r = await fox.handleRedirect(`https://a.example/cb?fox_code=fx1&state=${s2}`);
  assert.equal(r.status, "signed_in");
  assert.equal(await fox.getToken(), "at7");
  const c = await fox.handleRedirect("https://a.example/cb?fox_status=country_required&fox_ticket=fxc_1");
  assert.deepEqual(c, { status: "country_required", ticket: "fxc_1" });
  assert.equal((await fox.completeGoogleSignUp({ ticket: "fxc_1", country: "TR" })).user.country, "TR");
  await assert.rejects(fox.handleRedirect("https://a.example/cb?fox_error=access_denied"), (e) => e.code === "access_denied");
  assert.equal((await fox.getAppConfig()).sign_in.email_code, false);
});

test("profile: read and update with the access token", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/profile": (c) => (c.init.method === "PATCH" ? { body: { ...user, name: c.body.name, profile: c.body.profile } } : { body: { ...user, profile: { username: "a" } } }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await assert.rejects(fox.getProfile(), (e) => e.code === "signed_out");
  await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.equal((await fox.getProfile()).profile.username, "a");
  const u = await fox.updateProfile({ name: "Ece", profile: { username: "ece" } });
  assert.equal(u.name, "Ece");
  assert.equal(fox.user.profile.username, "ece");
  const call = f.calls.at(-1);
  assert.equal(call.init.method, "PATCH");
  assert.equal(call.init.headers.authorization, "Bearer at1");
});

test("multi-region: sign-up goes to the country's region, sign-in to the address's region", async () => {
  const hosts = [];
  const tr = { ...user, id: "usr_tr_1", region: "TR", country: "TR" };
  const f = async (url, init) => {
    const u = new URL(url);
    hosts.push(`${u.host}${u.pathname}`);
    const body = init.body ? JSON.parse(init.body) : undefined;
    const json = (b, status = 200) => new Response(status === 204 ? null : JSON.stringify(b), { status });
    if (u.pathname === "/v1/client/app") return json({ regions: { hosts: { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" }, countries: { TR: "TR" }, default: "EU" } });
    if (u.pathname === "/v1/client/sign_up") return u.host.startsWith("tr.") ? json({ status: "verification_sent" }, 202) : json({ error: { code: "wrong_region", message: "x", details: { region: "TR", host: "https://tr.auth.foxlogin.app" } } }, 409);
    if (u.pathname === "/v1/client/sign_up/verify" || u.pathname === "/v1/client/sign_in") return u.host.startsWith("tr.") ? json({ user: tr, ...pair(3) }) : json({ error: { code: "invalid_credentials", message: "x" } }, 401);
    if (u.pathname === "/v1/client/locate") return json({ region: body.email.endsWith(".tr") ? "TR" : "EU", host: body.email.endsWith(".tr") ? "https://tr.auth.foxlogin.app" : "https://eu.auth.foxlogin.app" });
    if (u.pathname === "/v1/client/token") return json(pair(4));
    if (u.pathname === "/v1/client/sign_out") return json(null, 204);
    return json({ error: { code: "not_found", message: "x" } }, 404);
  };
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signUp({ email: "ayse@anka.com.tr", password: "correct horse battery", country: "tr" });
  assert.ok(hosts.includes("tr.auth.foxlogin.app/v1/client/sign_up"));
  assert.ok(!hosts.includes("eu.auth.foxlogin.app/v1/client/sign_up"), "never sent to the wrong region");
  await fox.verifySignUp({ email: "ayse@anka.com.tr", code: "123456" });
  assert.equal(fox.user.region, "TR");
  await fox.refresh();
  assert.ok(hosts.includes("tr.auth.foxlogin.app/v1/client/token"), "refresh at the session's region");
  await fox.signOut();
  assert.ok(hosts.includes("tr.auth.foxlogin.app/v1/client/sign_out"));
  const fresh = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fresh.signIn({ email: "ayse@anka.com.tr", password: "correct horse battery" });
  assert.ok(hosts.includes("eu.auth.foxlogin.app/v1/client/locate"));
  assert.equal(fresh.user.id, "usr_tr_1");
  await assert.rejects(fresh.signUp({ email: "not-an-email", password: "x".repeat(10), country: "DE" }), (e) => e.code === "invalid_email");
  await assert.rejects(fresh.signUp({ email: "a@b.co", password: "x".repeat(10), country: "DE", profile: { phone: "0532 123" } }), (e) => e.code === "invalid_field" && e.details.field === "phone");
});

test("validators", () => {
  assert.equal(isValidEmail("ayse@anka.com.tr"), true);
  assert.equal(isValidEmail("ayse@anka"), false);
  assert.equal(isValidEmail("a b@c.de"), false);
  assert.equal(isValidEmail("a@b..co"), false);
  assert.equal(normalizePhone("+90 (532) 123-45-67"), "+905321234567");
  assert.equal(isValidPhone("05321234567"), false, "needs + and the country code");
  assert.equal(isValidPhone("+1 415 555 2671"), true);
  assert.equal(isValidUsername("ece_k"), true);
  assert.equal(isValidUsername("ec"), false);
  assert.equal(isValidUsername("a@b"), false);
});

test("2FA required by the application: setup and enable with the mfaToken finish the sign-in", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { status: "mfa_setup_required", mfa_token: "mfa_s1" } },
    "/v1/client/mfa/totp/setup": (c) => ({ status: c.body.mfa_token === "mfa_s1" ? 200 : 401, body: { secret: "ABC", otpauth_url: "otpauth://totp/x" } }),
    "/v1/client/mfa/totp/enable": (c) => ({ body: c.body.mfa_token === "mfa_s1" && c.body.code === "123456" ? { recovery_codes: [], user, ...pair(9) } : {} }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: { EU: "https://eu.auth.foxlogin.app" } });
  const r = await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(r, { status: "mfa_setup_required", mfaToken: "mfa_s1" });
  assert.equal(fox.state.status, "signed_out");
  assert.deepEqual(await fox.setupTotp({ mfaToken: "mfa_s1" }), { secret: "ABC", otpauthUrl: "otpauth://totp/x" });
  const done = await fox.enableTotp({ code: "123456", mfaToken: "mfa_s1" });
  assert.deepEqual(done.recoveryCodes, []);
  assert.equal(done.user.id, user.id);
  assert.equal(await fox.getToken(), "at9");
  // Signed in: the same calls use the access token.
  const g = mockFetch({ "/v1/client/mfa/totp/disable": { status: 204 } });
  fox.fetchImpl = g;
  await fox.disableTotp({ code: "654321" });
  assert.equal(g.calls[0].init.headers.authorization, "Bearer at9");
});

test("google: profile_required carries the fields; completeGoogleSignUp sends them", async () => {
  const f = mockFetch({
    "/v1/client/oauth/complete": (c) => ({ body: c.body.profile?.username === "ada" ? { user: { ...user, profile: { username: "ada" } }, ...pair(5) } : {} }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  const r = await fox.handleRedirect("https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE");
  assert.deepEqual(r, { status: "profile_required", ticket: "fxc_2", fields: ["username", "phone"], country: "DE" });
  await assert.rejects(fox.completeGoogleSignUp({ ticket: "fxc_2", profile: { username: "ada", phone: "0532" } }), (e) => e.code === "invalid_field");
  const s = await fox.completeGoogleSignUp({ ticket: "fxc_2", profile: { username: "ada", phone: "+905321112233" } });
  assert.equal(s.user.profile.username, "ada");
});

test("checkIp reads the IP country decision", async () => {
  const f = mockFetch({ "/v1/client/ip": { body: { country: "US", sign_up_allowed: false, sign_in_allowed: true, ip_check: true } } });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  assert.deepEqual(await fox.checkIp(), { country: "US", signUpAllowed: false, signInAllowed: true, ipCheck: true });
  assert.equal(f.calls[0].init.method, "GET");
});

test("SMS sign-in: locate by phone, send, verify", async () => {
  const f = mockFetch({
    "/v1/client/locate": (c) => ({ body: c.body.phone === "+905321234567" ? { region: "TR", host: "https://tr.auth.foxlogin.app" } : {} }),
    "/v1/client/sign_in/sms": { status: 202, body: { status: "code_sent" } },
    "/v1/client/sign_in/sms/verify": (c) => ({ body: c.body.code === "123456" ? { user: { ...user, region: "TR" }, ...pair(3) } : {} }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await assert.rejects(fox.sendSmsCode({ phone: "0532" }), (e) => e.code === "invalid_field");
  assert.deepEqual(await fox.sendSmsCode({ phone: "+90 532 123 45 67" }), { status: "code_sent" });
  assert.ok(f.calls.find((c) => c.path === "/v1/client/sign_in/sms").url.startsWith("https://tr.auth.foxlogin.app"));
  const r = await fox.signInWithSms({ phone: "+905321234567", code: "123456" });
  assert.equal(r.status, "signed_in");
  assert.equal(await fox.getToken(), "at3");
});
