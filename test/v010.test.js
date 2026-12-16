import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { FoxLogin, FoxLoginError, createPkce } from "../dist/index.js";
import { verifyToken, requireFreshAuth, FoxLoginAdmin } from "../dist/server.js";

const user = { id: "usr_eu_1", region: "EU", email: "a@b.com", email_verified: true, name: null, country: "DE", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };
const trUser = { ...user, id: "usr_tr_1", region: "TR", country: "TR" };
const pair = (n) => ({ session_id: `ses_${n}`, access_token: `at${n}`, refresh_token: `rt${n}`, token_type: "Bearer", expires_in: 600 });
const b64u = (v) => Buffer.from(v).toString("base64url");
const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const fixture = JSON.parse(readFileSync(new URL("./fixtures/rfc9964-ml-dsa-44.json", import.meta.url), "utf8"));

function mockFetch(routes) {
  const calls = [];
  const fn = async (url, init = {}) => {
    if (new URL(url).pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 }); // a server without discovery: the built-ins
    const u = new URL(url);
    calls.push({ url, host: u.host, path: u.pathname, query: u.searchParams, init, body: init.body ? JSON.parse(init.body) : undefined });
    const r = routes[u.pathname];
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const { status = 200, body, headers } = typeof r === "function" ? await r(calls.at(-1)) : r;
    return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
  };
  fn.calls = calls;
  /** The latest call to a path (the SDK may read /v1/client/app in between). */
  fn.last = (path) => calls.findLast((c) => c.path === path);
  return fn;
}

function browserStorage() {
  const store = new Map();
  globalThis.sessionStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  const nav = { assigned: "" };
  globalThis.location = { assign: (u) => (nav.assigned = u), href: "" };
  return nav;
}

const now = () => Math.floor(Date.now() / 1000);
const claims = (extra = {}) => ({ iss: "https://api.foxlogin.app", sub: "usr_eu_1", rgn: "EU", app: "app_1", sid: "ses_1", labels: {}, iat: now(), exp: now() + 600, ...extra });

/** An ML-DSA-44 JWS (RFC 9964) made with the RFC's all-zeros seed. */
function mldsaToken(payload, header = { alg: "ML-DSA-44", kid: fixture.jwk.kid }) {
  const { secretKey } = ml_dsa44.keygen(hex(fixture.priv));
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  return `${input}.${b64u(ml_dsa44.sign(new TextEncoder().encode(input), secretKey))}`;
}

async function keySet() {
  const eu = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const tr = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const pub = async (k, kid) => ({ ...(await exportJWK(k.publicKey)), kid, alg: "EdDSA", use: "sig" });
  const akp = { kty: "AKP", alg: "ML-DSA-44", pub: fixture.jwk.pub, kid: fixture.jwk.kid, use: "sig" };
  const jwks = { keys: [await pub(eu, "eu-v1"), await pub(tr, "tr-v1"), akp] };
  const sign = (key, kid, c = claims()) => new SignJWT(c).setProtectedHeader({ alg: "EdDSA", kid }).sign(key.privateKey);
  return { eu, tr, jwks, sign };
}

test("verifyToken picks the key by kid in a multi-key set and returns the auth facts", async () => {
  const { eu, tr, jwks, sign } = await keySet();
  const facts = { amr: ["pwd", "totp", "mfa"], auth_time: now() - 5, mfa: true, mfa_time: now() - 5, email: "a@b.com", email_verified: true };
  const c = await verifyToken(await sign(tr, "tr-v1", claims({ rgn: "TR", ...facts })), { jwks, multiApp: true });
  assert.deepEqual(c.amr, ["pwd", "totp", "mfa"]);
  assert.equal(c.mfa, true);
  assert.equal(c.email, "a@b.com");
  // Tokens without the newer claims still verify.
  assert.equal((await verifyToken(await sign(eu, "eu-v1"), { jwks, multiApp: true })).amr, undefined);
  const bad = (e) => e instanceof FoxLoginError && e.code === "invalid_token" && e.status === 401;
  // Signed by the EU key but naming the TR key, an unknown key, or no key.
  await assert.rejects(verifyToken(await sign(eu, "tr-v1"), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(await sign(eu, "eu-v9"), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(await new SignJWT(claims()).setProtectedHeader({ alg: "EdDSA" }).sign(eu.privateKey), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(await sign(eu, "eu-v1", claims({ exp: now() - 120 })), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(await sign(eu, "eu-v1"), { jwks, applicationId: "app_other" }), (e) => e.code === "wrong_application");
});

// fox-operations#3960: verifyToken refuses outright without applicationId or an explicit
// multiApp opt-in — it never silently falls back to accepting any application.
test("verifyToken requires applicationId (or multiApp) by default", async () => {
  const { eu, jwks, sign } = await keySet();
  const token = await sign(eu, "eu-v1");
  await assert.rejects(verifyToken(token, { jwks }), (e) => e.code === "missing_application_id");
  assert.equal((await verifyToken(token, { jwks, applicationId: "app_1" })).sub, "usr_eu_1");
  assert.equal((await verifyToken(token, { jwks, multiApp: true })).sub, "usr_eu_1");
});

test("verifyToken accepts ML-DSA-44 tokens (RFC 9964) and refuses forged ones", async () => {
  const { eu, jwks } = await keySet();
  // The library reproduces the RFC 9964 Appendix A.1 vector: seed → public key, and the published signature.
  assert.equal(b64u(ml_dsa44.keygen(hex(fixture.priv)).publicKey), fixture.jwk.pub);
  assert.equal(ml_dsa44.verify(hex(fixture.raw_signature), hex(fixture.raw_to_be_signed), hex(fixture.raw_public_key)), true);
  // Through verifyToken the RFC's JWS passes the signature check (its payload is a sentence, not claims) …
  await assert.rejects(verifyToken(fixture.jws, { jwks, multiApp: true }), (e) => e.code === "invalid_token" && /payload is not JSON/.test(e.message));
  // … and one changed character in the payload or the signature does not.
  const [h, p, s] = fixture.jws.split(".");
  const flip = (x) => (x[10] === "A" ? `${x.slice(0, 10)}B${x.slice(11)}` : `${x.slice(0, 10)}A${x.slice(11)}`);
  await assert.rejects(verifyToken(`${h}.${flip(p)}.${s}`, { jwks, multiApp: true }), (e) => /does not verify/.test(e.message));
  await assert.rejects(verifyToken(`${h}.${p}.${flip(s)}`, { jwks, multiApp: true }), (e) => /does not verify/.test(e.message));

  const token = mldsaToken(claims({ amr: ["passkey"], auth_time: now() }));
  assert.ok(token.length > 3000, "an ML-DSA-44 token is about 3.6 KB");
  const c = await verifyToken(token, { jwks, applicationId: "app_1" });
  assert.equal(c.sub, "usr_eu_1");
  assert.deepEqual(c.amr, ["passkey"]);
  const bad = (e) => e instanceof FoxLoginError && e.code === "invalid_token";
  await assert.rejects(verifyToken(mldsaToken(claims({ exp: now() - 120 })), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(mldsaToken(claims({ iss: "https://evil.example" })), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(mldsaToken(claims()), { jwks, applicationId: "app_other" }), (e) => e.code === "wrong_application");
  // A token cannot choose the algorithm it is checked with.
  await assert.rejects(verifyToken(mldsaToken(claims(), { alg: "ML-DSA-44", kid: "eu-v1" }), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(mldsaToken(claims(), { alg: "EdDSA", kid: fixture.jwk.kid }), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(await new SignJWT(claims()).setProtectedHeader({ alg: "EdDSA", kid: fixture.jwk.kid }).sign(eu.privateKey), { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken(mldsaToken(claims(), { alg: "ML-DSA-65", kid: fixture.jwk.kid }), { jwks, multiApp: true }), bad);
  // A key set entry that lies about its algorithm is not used.
  const lying = { keys: [{ ...jwks.keys[2], alg: "EdDSA" }] };
  await assert.rejects(verifyToken(token, { jwks: lying, multiApp: true }), bad);
  const short = { keys: [{ ...jwks.keys[2], pub: fixture.jwk.pub.slice(0, 100) }] };
  await assert.rejects(verifyToken(token, { jwks: short, multiApp: true }), bad);
});

test("verifyToken refuses none, HS256 and RS256 whatever the key set says", async () => {
  const { jwks } = await keySet();
  const bad = (e) => e instanceof FoxLoginError && e.code === "invalid_token";
  for (const alg of ["none", "HS256", "RS256", "ES256"]) {
    const t = `${b64u(JSON.stringify({ alg, kid: "eu-v1" }))}.${b64u(JSON.stringify(claims()))}.${alg === "none" ? "" : b64u("x".repeat(64))}`;
    await assert.rejects(verifyToken(t, { jwks, multiApp: true }), bad, alg);
  }
  await assert.rejects(verifyToken("not-a-token", { jwks, multiApp: true }), bad);
  await assert.rejects(verifyToken("", { jwks, multiApp: true }), bad);
});

test("verifyToken caches the remote key set and fetches it again once for a new kid", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const { eu, tr, jwks, sign } = await keySet();
  let served = { keys: [jwks.keys[0]] };
  let fetches = 0;
  const fetchImpl = async (url) => {
    fetches += 1;
    assert.equal(url, "https://keys.test/.well-known/jwks.json");
    return new Response(JSON.stringify(served), { status: 200 });
  };
  const opts = { jwksUrl: "https://keys.test/.well-known/jwks.json", fetch: fetchImpl, multiApp: true };
  const c = () => claims({ iat: now(), exp: now() + 600 });
  await verifyToken(await sign(eu, "eu-v1", c()), opts);
  await verifyToken(await sign(eu, "eu-v1", c()), opts);
  assert.equal(fetches, 1, "cached");
  // A key rotated in later: unknown kid → one refetch (not more often than every 30 s).
  served = jwks;
  await assert.rejects(verifyToken(await sign(tr, "tr-v1", c()), opts), (e) => e.code === "invalid_token");
  assert.equal(fetches, 1, "no refetch storm right after a fetch");
  t.mock.timers.tick(31_000);
  assert.equal((await verifyToken(await sign(tr, "tr-v1", c()), opts)).sub, "usr_eu_1");
  assert.equal(fetches, 2);
  assert.equal((await verifyToken(mldsaToken(c()), opts)).sub, "usr_eu_1");
  assert.equal(fetches, 2);
  t.mock.timers.tick(60 * 60 * 1000 + 1);
  await verifyToken(await sign(eu, "eu-v1", c()), opts);
  assert.equal(fetches, 3, "refetched after an hour");
});

test("requireFreshAuth checks auth_time and the second factor", () => {
  const need = (factor) => (e) => e instanceof FoxLoginError && e.code === "step_up_required" && e.status === 403 && e.details.factor === factor;
  requireFreshAuth(claims({ auth_time: now() - 30 }), { maxAge: 300 });
  assert.throws(() => requireFreshAuth(claims({ auth_time: now() - 900 }), { maxAge: 300 }), need("password"));
  assert.throws(() => requireFreshAuth(claims(), { maxAge: 300 }), need("password"));
  assert.throws(() => requireFreshAuth(claims({ auth_time: now() }), { mfa: true }), need("mfa"));
  requireFreshAuth(claims({ mfa: true, mfa_time: now() - 10 }), { mfa: true, mfaMaxAge: 60 });
  assert.throws(() => requireFreshAuth(claims({ mfa: true, mfa_time: now() - 600 }), { mfaMaxAge: 60 }), need("mfa"));
});

test("step-up replaces the access token and keeps the refresh token", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/step_up": (c) =>
      c.body.password === "pw"
        ? { body: { session_id: "ses_1", access_token: "at-fresh", token_type: "Bearer", expires_in: 600, auth_time: 1796900000, amr: ["pwd"], mfa: false } }
        : c.body.code === "123456"
          ? { body: { session_id: "ses_1", access_token: "at-mfa", token_type: "Bearer", expires_in: 600, auth_time: 1796900001, amr: ["pwd", "totp", "mfa"], mfa: true } }
          : { status: 401, body: { error: { code: "invalid_credentials", message: "x" } } },
    "/v1/client/token": (c) => ({ body: c.body.refresh_token === "rt1" ? pair(2) : {} }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await assert.rejects(fox.stepUp({ password: "pw" }), (e) => e.code === "signed_out");
  await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(await fox.stepUp({ password: "pw" }), { authTime: 1796900000, amr: ["pwd"], mfa: false });
  const call = f.calls.at(-1);
  assert.deepEqual(call.body, { password: "pw" });
  assert.equal(call.init.headers.authorization, "Bearer at1");
  assert.equal(await fox.getToken(), "at-fresh");
  assert.deepEqual(await fox.stepUp({ code: "123456" }), { authTime: 1796900001, amr: ["pwd", "totp", "mfa"], mfa: true });
  assert.deepEqual(f.calls.at(-1).body, { code: "123456" });
  await assert.rejects(fox.stepUp({ password: "wrong" }), (e) => e.code === "invalid_credentials");
  assert.equal(await fox.getToken(), "at-mfa", "a refused step-up changes nothing");
  assert.equal(await fox.refresh(), "at2", "the refresh token was kept");
});

test("sign-up in steps: start goes to the country's region, code and complete to the same host", async () => {
  const f = mockFetch({
    "/v1/client/app": { body: { regions: { hosts: { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" }, countries: { TR: "TR" }, default: "EU" } } },
    "/v1/client/sign_up/start": (c) => (c.host.startsWith("tr.") ? { status: 202, body: { status: "verification_sent" } } : { status: 409, body: { error: { code: "wrong_region", message: "x", details: { region: "TR", host: "https://tr.auth.foxlogin.app" } } } }),
    "/v1/client/sign_up/code": (c) => (c.body.code === "482913" ? { body: { status: "code_valid" } } : { status: 400, body: { error: { code: "invalid_code", message: "x" } } }),
    "/v1/client/sign_up/complete": { body: { user: trUser, ...pair(3) } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await assert.rejects(fox.startSignUp({ email: "nope", country: "TR" }), (e) => e.code === "invalid_email");
  assert.deepEqual(await fox.startSignUp({ email: "elif@example.com", country: "TR" }), { status: "verification_sent" });
  assert.deepEqual(f.calls.at(-1).body, { email: "elif@example.com", country: "TR" });
  assert.equal(f.calls.at(-1).host, "tr.auth.foxlogin.app");
  await assert.rejects(fox.checkSignUpCode({ email: "elif@example.com", code: "000000" }), (e) => e.code === "invalid_code");
  assert.deepEqual(await fox.checkSignUpCode({ email: "elif@example.com", code: "482913" }), { status: "code_valid" });
  const r = await fox.completeSignUp({ email: "elif@example.com", code: "482913", password: "correct-horse-battery", name: "Elif Kaya", profile: { username: "elifk" } });
  assert.equal(r.status, "signed_in");
  assert.deepEqual(f.calls.at(-1).body, { email: "elif@example.com", code: "482913", password: "correct-horse-battery", name: "Elif Kaya", profile: { username: "elifk" } });
  assert.ok(f.calls.filter((c) => c.path !== "/v1/client/app").every((c) => c.host === "tr.auth.foxlogin.app"));
  assert.equal(await fox.getToken(), "at3");

  // A server that knows no region map: the wrong host answers 409 once and the SDK follows it.
  const g = mockFetch({
    "/v1/client/sign_up/start": (c) => (c.host.startsWith("tr.") ? { status: 202, body: { status: "verification_sent" } } : { status: 409, body: { error: { code: "wrong_region", message: "x", details: { region: "TR", host: "https://tr.auth.foxlogin.app/" } } } }),
    "/v1/client/sign_up/code": { body: { status: "code_valid" } },
  });
  const fox2 = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: g });
  await fox2.startSignUp({ email: "a@b.co", country: "XX" });
  await fox2.checkSignUpCode({ email: "a@b.co", code: "1" });
  assert.deepEqual(g.calls.filter((c) => c.path.startsWith("/v1/client/sign_up")).map((c) => c.host), ["eu.auth.foxlogin.app", "tr.auth.foxlogin.app", "tr.auth.foxlogin.app"]);
});

test("password reset by link: the token names the region to finish on", async () => {
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "EU", host: "https://eu.auth.foxlogin.app" } },
    "/v1/client/password_reset": (c) => ({ status: 202, body: { status: c.body.redirect_url ? "link_sent" : "code_sent" } }),
    "/v1/client/password_reset/link/check": (c) => (c.body.token === "prt_tr_3f9a" ? { body: { status: "valid" } } : { status: 400, body: { error: { code: "invalid_reset_token", message: "x" } } }),
    "/v1/client/password_reset/link/confirm": (c) => ({ body: c.body.password === "new-password" ? { user: trUser, ...pair(4) } : {} }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" } });
  assert.deepEqual(await fox.startPasswordReset({ email: "a@b.com" }), { status: "code_sent" });
  assert.deepEqual(f.calls.at(-1).body, { email: "a@b.com" });
  assert.deepEqual(await fox.startPasswordReset({ email: "a@b.com", redirectUrl: "https://anka.io/reset" }), { status: "link_sent" });
  assert.deepEqual(f.calls.at(-1).body, { email: "a@b.com", redirect_url: "https://anka.io/reset" });
  assert.deepEqual(await fox.checkPasswordResetLink({ token: "prt_tr_3f9a" }), { status: "valid" });
  assert.equal(f.calls.at(-1).host, "tr.auth.foxlogin.app");
  await assert.rejects(fox.checkPasswordResetLink({ token: "prt_eu_old" }), (e) => e.code === "invalid_reset_token");
  assert.equal(f.calls.at(-1).host, "eu.auth.foxlogin.app");
  const r = await fox.confirmPasswordResetLink({ token: "prt_tr_3f9a", password: "new-password" });
  assert.equal(r.status, "signed_in");
  assert.deepEqual(f.calls.at(-1).body, { token: "prt_tr_3f9a", password: "new-password" });
  assert.equal(f.calls.at(-1).host, "tr.auth.foxlogin.app");
  assert.equal(await fox.getToken(), "at4");
});

test("passkeys: add, list, rename, remove, sign in without an email, and as the second step", async () => {
  const options = { publicKey: { challenge: "Y2hhbGxlbmdl", rpId: "example.com" } };
  const passkey = { id: "psk_1", name: "MacBook", backed_up: true, created_at: "2026-12-02T09:14:00Z", last_used_at: null };
  const f = mockFetch({
    "/v1/client/sign_in": { body: { status: "mfa_required", mfa_token: "mfa_p", factors: ["totp", "passkey"] } },
    "/v1/client/sign_in/passkey": { body: { passkey_token: "pkt_signin", options, expires_in: 300 } },
    "/v1/client/sign_in/passkey/verify": (c) => (c.body.passkey_token === "pkt_signin" && c.body.credential.id === "cred-get" ? { body: { user, ...pair(1) } } : { status: 401, body: { error: { code: "invalid_passkey", message: "x" } } }),
    "/v1/client/sign_in/mfa/passkey": (c) => ({ body: c.body.mfa_token === "mfa_p" ? { passkey_token: "pkt_mfa", options, expires_in: 300 } : {} }),
    "/v1/client/sign_in/mfa/passkey/verify": (c) => ({ body: c.body.mfa_token === "mfa_p" && c.body.passkey_token === "pkt_mfa" && c.body.credential.id === "cred-get" ? { user, ...pair(2) } : {} }),
    "/v1/client/passkeys/register/start": { body: { passkey_token: "pkt_reg", options, expires_in: 300 } },
    "/v1/client/passkeys/register/finish": (c) => ({ status: 201, body: { ...passkey, name: c.body.name ?? "Passkey" } }),
    "/v1/client/passkeys": { body: { data: [passkey] } },
    "/v1/client/passkeys/psk_1": (c) => (c.init.method === "DELETE" ? { status: 204 } : { body: { ...passkey, name: c.body.name } }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });

  // No WebAuthn in this runtime: a clear error, and the low-level calls still work.
  delete globalThis.PublicKeyCredential;
  await assert.rejects(fox.signInWithPasskey(), (e) => e.code === "passkeys_unsupported");
  const c = await fox.startPasskeySignIn();
  assert.deepEqual(c, { passkeyToken: "pkt_signin", options, expiresIn: 300 });
  assert.equal(f.calls.at(-1).init.body, undefined);
  assert.equal(f.calls.at(-1).init.headers["x-fox-publishable-key"], "pk_live_eu_x");

  // A browser: the options are parsed, the prompt runs, the answer goes back as JSON.
  const seen = [];
  globalThis.PublicKeyCredential = {
    parseCreationOptionsFromJSON: (o) => ({ parsed: "create", ...o }),
    parseRequestOptionsFromJSON: (o) => ({ parsed: "get", ...o }),
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      credentials: {
        create: async (o) => (seen.push(o), { toJSON: () => ({ id: "cred-new", type: "public-key" }) }),
        get: async (o) => (seen.push(o), { toJSON: () => ({ id: "cred-get", type: "public-key" }) }),
      },
    },
  });
  const r = await fox.signInWithPasskey();
  assert.equal(r.status, "signed_in");
  assert.deepEqual(seen[0], { publicKey: { parsed: "get", ...options.publicKey } });
  assert.deepEqual(f.last("/v1/client/sign_in/passkey/verify").body, { passkey_token: "pkt_signin", credential: { id: "cred-get", type: "public-key" } });

  const added = await fox.registerPasskey({ name: "MacBook" });
  assert.equal(added.id, "psk_1");
  assert.deepEqual(seen[1], { publicKey: { parsed: "create", ...options.publicKey } });
  assert.deepEqual(f.calls.at(-1).body, { passkey_token: "pkt_reg", credential: { id: "cred-new", type: "public-key" }, name: "MacBook" });
  assert.equal(f.calls.at(-1).init.headers.authorization, "Bearer at1");
  assert.deepEqual(await fox.listPasskeys(), [passkey]);
  assert.equal(f.calls.at(-1).init.method, "GET");
  assert.equal((await fox.renamePasskey({ id: "psk_1", name: "Phone" })).name, "Phone");
  assert.equal(f.calls.at(-1).init.method, "PATCH");
  await fox.deletePasskey({ id: "psk_1" });
  assert.equal(f.calls.at(-1).init.method, "DELETE");

  // Second step: the sign-in says which factors the user has.
  const fox2 = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: { EU: "https://eu.auth.foxlogin.app" } });
  const step = await fox2.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(step, { status: "mfa_required", mfaToken: "mfa_p", factors: ["totp", "passkey"] });
  assert.equal((await fox2.verifyMfaWithPasskey({ mfaToken: step.mfaToken })).id, "usr_eu_1");
  assert.equal(await fox2.getToken(), "at2");

  // The user closes the prompt.
  globalThis.navigator.credentials.get = async () => {
    throw new Error("NotAllowedError");
  };
  await assert.rejects(fox.signInWithPasskey(), (e) => e.code === "passkey_cancelled");
  delete globalThis.PublicKeyCredential;
});

test("invitations: lookup follows the token's region, accept signs in", async () => {
  const info = { status: "pending", application: { id: "app_1", name: "Anka" }, email: "deniz@example.com", country: "TR", name: "Deniz", profile: {}, inviter_name: "Kerem", labels: { store: ["kadikoy"] }, redirect_url: null, expires_at: "2026-12-17T00:00:00Z", password: { allowed: true, required: false }, user_fields: { fields: {}, custom: [] } };
  const wrong = { status: 409, body: { error: { code: "wrong_region", message: "x", details: { region: "TR", host: "https://tr.auth.foxlogin.app" } } } };
  const f = mockFetch({
    "/v1/client/app": { status: 500, body: { error: { code: "internal", message: "x" } } },
    "/v1/client/invitations/lookup": (c) => (c.host.startsWith("tr.") ? (c.body.token === "fit_tr_Q9x" || c.body.token === "legacy" ? { body: info } : { status: 404, body: { error: { code: "invitation_not_found", message: "x" } } }) : wrong),
    "/v1/client/invitations/accept": (c) => (c.host.startsWith("tr.") ? { body: { user: trUser, ...pair(5) } } : wrong),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  assert.equal((await fox.lookupInvitation({ token: "fit_tr_Q9x" })).inviter_name, "Kerem");
  assert.deepEqual(f.calls.filter((c) => c.path.endsWith("/lookup")).map((c) => c.host), ["tr.auth.foxlogin.app"], "the prefix names the region");
  // A token without a region prefix goes to the entry host and follows wrong_region once.
  assert.equal((await fox.lookupInvitation({ token: "legacy" })).email, "deniz@example.com");
  assert.deepEqual(f.calls.filter((c) => c.path.endsWith("/lookup")).slice(1).map((c) => c.host), ["eu.auth.foxlogin.app", "tr.auth.foxlogin.app"]);
  await assert.rejects(fox.lookupInvitation({ token: "fit_tr_unknown" }), (e) => e.code === "invitation_not_found" && e.status === 404);
  const r = await fox.acceptInvitation({ token: "legacy", password: "correct-horse-battery", profile: { username: "deniz" } });
  assert.equal(r.status, "signed_in");
  assert.deepEqual(f.last("/v1/client/invitations/accept").body, { token: "legacy", password: "correct-horse-battery", profile: { username: "deniz" } });
  assert.equal(fox.user.region, "TR");
  assert.equal(await fox.getToken(), "at5");
});

test("providers: start URLs, the shared return handler, and magic links", async () => {
  const nav = browserStorage();
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: "https://tr.auth.foxlogin.app" } },
    "/v1/client/oauth/token": (c) => ({ body: c.body.code === "fx1" ? { user, ...pair(7) } : {} }),
    "/v1/client/sign_in/magic_link": { status: 202, body: { status: "link_sent" } },
    "/v1/client/sign_in/magic_link/verify": (c) => (c.body.token === "fxm_1" ? { body: { user: trUser, ...pair(8) } } : { status: 400, body: { error: { code: "invalid_link", message: "x" } } }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" } });
  const challenge = "c".repeat(43); // PKCE-shaped (fox-operations#3966): base64url, 43 chars
  for (const provider of ["microsoft", "github", "apple", "google"]) {
    const u = new URL(fox.oauthSignInUrl({ provider, redirectUri: "https://a.example/cb", country: "TR", state: "s1", codeChallenge: challenge }));
    assert.equal(u.origin + u.pathname, `https://eu.auth.foxlogin.app/v1/oauth/${provider}/start`);
    assert.deepEqual(Object.fromEntries(u.searchParams), { publishable_key: "pk_live_eu_x", redirect_uri: "https://a.example/cb", state: "s1", code_challenge: challenge, code_challenge_method: "S256", country: "TR" });
  }
  assert.equal(
    fox.googleSignInUrl({ redirectUri: "https://a.example/cb", state: "s1", codeChallenge: challenge }),
    fox.oauthSignInUrl({ provider: "google", redirectUri: "https://a.example/cb", state: "s1", codeChallenge: challenge }),
  );
  await fox.signInWithProvider({ provider: "github", redirectUri: "https://a.example/cb" });
  const state = new URL(nav.assigned).searchParams.get("state");
  assert.ok(new URL(nav.assigned).pathname.endsWith("/v1/oauth/github/start") && state.length >= 16);
  assert.match(new URL(nav.assigned).searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
  await assert.rejects(fox.handleRedirect(`https://a.example/cb?fox_error=email_not_verified&state=${state}`), (e) => e.code === "email_not_verified" && e.retryable === false);
  await fox.signInWithProvider({ provider: "microsoft", redirectUri: "https://a.example/cb" });
  const s2 = new URL(nav.assigned).searchParams.get("state");
  assert.equal((await fox.handleRedirect(`https://a.example/cb?fox_code=fx1&state=${s2}&fox_region=eu`)).status, "signed_in");
  await fox.signOut();

  assert.deepEqual(await fox.sendMagicLink({ email: "elif@example.com", redirectUri: "https://a.example/cb" }), { status: "link_sent" });
  const asked = f.calls.at(-1).body;
  assert.deepEqual({ email: asked.email, redirect_uri: asked.redirect_uri }, { email: "elif@example.com", redirect_uri: "https://a.example/cb" });
  assert.match(asked.code_challenge, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(f.calls.at(-1).host, "tr.auth.foxlogin.app");
  // The link may open in another browser: a waiting social-sign-in state must not block it.
  await fox.signInWithProvider({ provider: "github", redirectUri: "https://a.example/cb" });
  const r = await fox.handleRedirect("https://a.example/cb?fox_magic=fxm_1&fox_region=tr");
  assert.equal(r.status, "signed_in");
  assert.equal(f.calls.at(-1).body.token, "fxm_1");
  assert.equal(createHash("sha256").update(f.calls.at(-1).body.code_verifier).digest("base64url"), asked.code_challenge);
  assert.equal(f.calls.at(-1).host, "tr.auth.foxlogin.app");
  assert.equal(await fox.getToken(), "at8");
  await assert.rejects(fox.signInWithMagicLink({ token: "fxm_used", region: "tr" }), (e) => e.code === "invalid_link");
});

test("social sign-in PKCE (fox-operations#3966): start requires state+codeChallenge; a fox_code without the matching verifier signs nobody in", async () => {
  const nav = browserStorage();
  const seen = [];
  const f = mockFetch({
    "/v1/client/oauth/token": (c) => {
      seen.push(c.body);
      // The server's real check: the SHA-256 of code_verifier must equal the challenge the
      // start call sent. Anyone redeeming the code without the (correct) verifier is refused.
      const challenge = c.body.code_verifier ? createHash("sha256").update(String(c.body.code_verifier)).digest("base64url") : null;
      return challenge && c.body.code === "fx9" ? { body: { user, ...pair(9) } } : { status: 400, body: { error: { code: "pkce_mismatch", message: "x" } } };
    },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  // The SDK always sends state + code_challenge/code_challenge_method at start.
  await fox.signInWithProvider({ provider: "github", redirectUri: "https://a.example/cb" });
  const started = new URL(nav.assigned);
  assert.ok(started.searchParams.get("state")?.length >= 16);
  assert.match(started.searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
  assert.equal(started.searchParams.get("code_challenge_method"), "S256");

  // Login-CSRF repro: a victim browser that never started a flow (no `state`/verifier kept)
  // merely follows a `fox_code` redirect URL an attacker leaked (Referer, log, history, a
  // sent link). Before fox-operations#3966, `state` was optional so this check was skipped
  // and the code alone would sign the victim in as whoever the code belongs to. Now the
  // server also requires the matching `code_verifier`, which this cold browser never has.
  globalThis.sessionStorage?.clear?.();
  const freshStore = new Map();
  globalThis.sessionStorage = { getItem: (k) => freshStore.get(k) ?? null, setItem: (k, v) => freshStore.set(k, v), removeItem: (k) => freshStore.delete(k) };
  await assert.rejects(fox.handleRedirect("https://a.example/cb?fox_code=fx9&state=whatever-the-attacker-put-here"), (e) => e.code === "pkce_mismatch");
  assert.equal(seen.at(-1).code_verifier, null, "a browser that never started this flow has no verifier to send");

  // The browser that actually started the flow (and kept the matching verifier) signs in.
  globalThis.sessionStorage = { getItem: (k) => freshStore.get(k) ?? null, setItem: (k, v) => freshStore.set(k, v), removeItem: (k) => freshStore.delete(k) };
  await fox.signInWithProvider({ provider: "github", redirectUri: "https://a.example/cb" });
  const s2 = new URL(nav.assigned).searchParams.get("state");
  const r = await fox.handleRedirect(`https://a.example/cb?fox_code=fx9&state=${s2}`);
  assert.equal(r.status, "signed_in");
  assert.ok(seen.at(-1).code_verifier, "the originating browser sends its real verifier");
});

test("SMS as a second factor: sign-in step, enrolment, removal", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { status: "mfa_required", mfa_token: "mfa_s", factors: ["sms"] } },
    "/v1/client/sign_in/mfa/sms": (c) => ({ status: 202, body: c.body.mfa_token === "mfa_s" ? { status: "code_sent" } : {} }),
    "/v1/client/sign_in/mfa": (c) => (c.body.factor === "sms" && c.body.code === "111111" ? { body: { user, ...pair(1) } } : { status: 400, body: { error: { code: "invalid_mfa_code", message: "x" } } }),
    "/v1/client/mfa/sms/setup": { status: 202, body: { status: "code_sent" } },
    "/v1/client/mfa/sms/enable": (c) => ({ body: c.body.mfa_token ? { factor: "sms", phone: "+90••••••••67", user, ...pair(2) } : { factor: "sms", phone: "+90••••••••67" } }),
    "/v1/client/mfa/sms/send": { status: 202, body: { status: "code_sent" } },
    "/v1/client/mfa/sms/remove": { status: 204 },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: { EU: "https://eu.auth.foxlogin.app" } });
  const r = await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(r.factors, ["sms"]);
  assert.deepEqual(await fox.sendMfaSmsCode({ mfaToken: r.mfaToken }), { status: "code_sent" });
  await assert.rejects(fox.verifyMfa({ mfaToken: r.mfaToken, code: "111111" }), (e) => e.code === "invalid_mfa_code");
  assert.deepEqual(f.calls.at(-1).body, { mfa_token: "mfa_s", code: "111111" }, "no factor unless asked: older servers");
  assert.equal((await fox.verifyMfa({ mfaToken: r.mfaToken, code: "111111", factor: "sms" })).id, "usr_eu_1");
  assert.deepEqual(f.calls.at(-1).body, { mfa_token: "mfa_s", code: "111111", factor: "sms" });

  await assert.rejects(fox.setupSmsMfa({ phone: "0532" }), (e) => e.code === "invalid_field");
  assert.deepEqual(await fox.setupSmsMfa({ phone: "+90 532 123 45 67" }), { status: "code_sent" });
  assert.deepEqual(f.calls.at(-1).body, { phone: "+905321234567" });
  assert.equal(f.calls.at(-1).init.headers.authorization, "Bearer at1");
  assert.deepEqual(await fox.enableSmsMfa({ code: "222222" }), { factor: "sms", phone: "+90••••••••67", user: null });
  assert.deepEqual(await fox.sendSmsMfaCode(), { status: "code_sent" });
  await fox.removeSmsMfa({ code: "333333" });
  assert.deepEqual(f.calls.at(-1).body, { code: "333333" });

  // During mfa_setup_required the mfaToken stands in for the access token and enabling signs in.
  const fox2 = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox2.setupSmsMfa({ phone: "+905321234567", mfaToken: "mfa_setup" });
  assert.deepEqual(f.calls.at(-1).body, { phone: "+905321234567", mfa_token: "mfa_setup" });
  assert.equal(f.calls.at(-1).init.headers.authorization, undefined);
  assert.equal((await fox2.enableSmsMfa({ code: "222222", mfaToken: "mfa_setup" })).user.id, "usr_eu_1");
  assert.equal(await fox2.getToken(), "at2");
});

test("hosted pages: S256 PKCE and state out, code exchange on the returned region", async () => {
  const nav = browserStorage();
  const f = mockFetch({
    "/v1/client/hosted/token": (c) =>
      c.body.code === "hc_1" ? { body: { user: trUser, ...pair(6) } } : { status: 400, body: { error: { code: "invalid_grant", message: "x", details: { reason: "invalid_code" } } } },
    "/v1/client/sign_out": { status: 204 },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" } });

  const { codeVerifier, codeChallenge } = await createPkce();
  assert.match(codeVerifier, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(codeChallenge, createHash("sha256").update(codeVerifier).digest("base64url"));
  const manual = new URL(fox.hostedSignInUrl({ redirectUri: "https://a.example/cb", state: "st", codeChallenge, locale: "tr", page: "sign-up" }));
  assert.equal(manual.origin + manual.pathname, "https://eu.auth.foxlogin.app/hosted/sign-up");
  assert.deepEqual(Object.fromEntries(manual.searchParams), { publishable_key: "pk_live_eu_x", redirect_uri: "https://a.example/cb", state: "st", code_challenge: codeChallenge, code_challenge_method: "S256", locale: "tr" });

  assert.equal(await fox.handleHostedRedirect("https://a.example/cb"), null);
  await fox.signInWithHostedPage({ redirectUri: "https://a.example/cb" });
  const out = new URL(nav.assigned);
  assert.equal(out.pathname, "/hosted/sign-in");
  const state = out.searchParams.get("state");
  const challenge = out.searchParams.get("code_challenge");
  assert.ok(state.length >= 16 && challenge.length === 43);
  assert.equal(out.searchParams.get("code_challenge_method"), "S256");

  // A return with another state is refused before anything is sent, and the kept state is spent.
  await assert.rejects(fox.handleHostedRedirect("https://a.example/cb?code=hc_1&state=forged&fox_region=tr"), (e) => e.code === "invalid_state");
  await assert.rejects(fox.handleHostedRedirect(`https://a.example/cb?code=hc_1&state=${state}&fox_region=tr`), (e) => e.code === "invalid_state");
  assert.equal(f.calls.length, 0);

  await fox.signInWithHostedPage({ redirectUri: "https://a.example/cb" });
  const again = new URL(nav.assigned).searchParams;
  const r = await fox.handleHostedRedirect(`https://a.example/cb?code=hc_1&state=${again.get("state")}&fox_region=tr`);
  assert.equal(r.status, "signed_in");
  const call = f.calls.at(-1);
  assert.equal(call.host, "tr.auth.foxlogin.app");
  assert.equal(call.init.headers["x-fox-publishable-key"], "pk_live_eu_x");
  assert.deepEqual(Object.keys(call.body).sort(), ["code", "code_verifier", "redirect_uri"]);
  assert.equal(call.body.redirect_uri, "https://a.example/cb");
  assert.equal(createHash("sha256").update(call.body.code_verifier).digest("base64url"), again.get("code_challenge"), "the verifier matches the challenge that was sent");
  assert.equal(await fox.getToken(), "at6");

  const so = new URL(await fox.hostedSignOutUrl({ redirectUri: "https://a.example/bye", state: "x" }));
  assert.equal(so.origin + so.pathname, "https://tr.auth.foxlogin.app/hosted/sign-out");
  assert.deepEqual(Object.fromEntries(so.searchParams), { publishable_key: "pk_live_eu_x", redirect_uri: "https://a.example/bye", session_id: "ses_6", state: "x" });
  await fox.signOut();
  assert.equal(await fox.hostedSignOutUrl({ redirectUri: "https://a.example/bye" }), null);
  await assert.rejects(fox.exchangeHostedCode({ code: "hc_used", codeVerifier, redirectUri: "https://a.example/cb", region: "tr" }), (e) => e.code === "invalid_grant" && e.details.reason === "invalid_code");
});

test("admin: users.batch, passkeys, invitations and providers", async () => {
  const inv = { id: "inv_tr_1", region: "TR", email: "deniz@example.com", country: "TR", status: "pending", send_count: 1 };
  const f = mockFetch({
    "/v1/applications/app_1/users/batch": (c) => (c.body.ids.length > 100 ? { status: 400, body: { error: { code: "too_many_ids", message: "x", details: { max: 100, ids: c.body.ids.length } } } } : { body: { data: [user], not_found: ["usr_eu_0"], regions_unavailable: [], partial: false } }),
    "/v1/applications/app_1/users/usr_eu_1/passkeys": { body: { data: [{ id: "psk_1", name: "MacBook", backed_up: true, created_at: "x", last_used_at: null }] } },
    "/v1/applications/app_1/users/usr_eu_1/passkeys/psk_1": { status: 204 },
    "/v1/applications/app_1/invitations": (c) => (c.init.method === "GET" ? { body: { data: [inv], next_cursor: null, partial: false, regions_unavailable: [], counts: { pending: 1, accepted: 0, revoked: 0, expired: 0 } } } : c.body.email === "dup@example.com" ? { status: 409, body: { error: { code: "invitation_exists", message: "x", details: { invitation_id: "inv_tr_1" } } } } : { status: 201, body: inv }),
    "/v1/applications/app_1/invitations/bulk": { body: { data: [{ email: "deniz@example.com", status: "created", invitation: inv }, { email: "elif@example.com", status: "failed", error: { code: "email_exists", message: "x", details: { user_id: "usr_tr_8" } } }], created: 1, failed: 1 } },
    "/v1/applications/app_1/invitations/inv_tr_1": { body: inv },
    "/v1/applications/app_1/invitations/inv_tr_1/revoke": { body: { ...inv, status: "revoked" } },
    "/v1/applications/app_1/invitations/inv_tr_1/resend": { body: { ...inv, send_count: 2 } },
    "/v1/applications/app_1/providers": { body: { data: [{ provider: "google", enabled: true, mode: "platform" }] } },
    "/v1/applications/app_1/providers/apple": (c) => ({ body: { provider: "apple", enabled: c.init.method === "PUT" ? c.body.enabled : false, mode: "custom", client_id: "dev.anka.web", secret_set: true, status: "ready", redirect_url: "https://callback.foxlogin.app/v1/oauth/apple/callback", shown_name: null } }),
  });
  const admin = new FoxLoginAdmin({ secretKey: "sk_live_eu_x", fetch: f, baseUrl: "https://api.test" });
  const b = await admin.users.batch("app_1", ["usr_eu_1", "usr_eu_0"]);
  assert.deepEqual([b.data[0].id, b.not_found, b.partial], ["usr_eu_1", ["usr_eu_0"], false]);
  assert.deepEqual([f.calls[0].init.method, f.calls[0].body], ["POST", { ids: ["usr_eu_1", "usr_eu_0"] }]);
  await assert.rejects(admin.users.batch("app_1", Array.from({ length: 101 }, (_, i) => `usr_eu_${i}`)), (e) => e.code === "too_many_ids" && e.details.max === 100);
  assert.equal((await admin.users.listPasskeys("app_1", "usr_eu_1")).data[0].id, "psk_1");
  await admin.users.deletePasskey("app_1", "usr_eu_1", "psk_1");
  assert.equal(f.calls.at(-1).init.method, "DELETE");

  const made = await admin.invitations.create("app_1", { email: "deniz@example.com", country: "TR", name: "Deniz Arslan", labels: { store: ["kadikoy"] }, redirectUrl: "https://anka.io/auth/callback", expiresInDays: 7, inviterName: "Kerem" });
  assert.equal(made.id, "inv_tr_1");
  assert.deepEqual(f.calls.at(-1).body, { email: "deniz@example.com", country: "TR", name: "Deniz Arslan", labels: { store: ["kadikoy"] }, redirect_url: "https://anka.io/auth/callback", expires_in_days: 7, inviter_name: "Kerem" });
  await assert.rejects(admin.invitations.create("app_1", { email: "dup@example.com", country: "TR" }), (e) => e.code === "invitation_exists" && e.details.invitation_id === "inv_tr_1");
  const bulk = await admin.invitations.bulk("app_1", { emails: ["deniz@example.com", "elif@example.com"], country: "TR", expiresInDays: 3 });
  assert.deepEqual([bulk.created, bulk.failed, bulk.data[1].error.code], [1, 1, "email_exists"]);
  assert.deepEqual(f.calls.at(-1).body, { emails: ["deniz@example.com", "elif@example.com"], country: "TR", expires_in_days: 3 });
  const page = await admin.invitations.list("app_1", { status: "pending", email: "deniz@example.com", limit: 10 });
  assert.equal(page.counts.pending, 1);
  assert.deepEqual(Object.fromEntries(f.calls.at(-1).query), { status: "pending", email: "deniz@example.com", limit: "10" });
  assert.equal((await admin.invitations.get("app_1", "inv_tr_1")).status, "pending");
  assert.equal((await admin.invitations.revoke("app_1", "inv_tr_1")).status, "revoked");
  assert.equal((await admin.invitations.resend("app_1", "inv_tr_1")).send_count, 2);
  assert.deepEqual([f.calls.at(-1).init.method, f.calls.at(-1).init.body], ["POST", undefined]);

  assert.equal((await admin.providers.list("app_1")).data[0].provider, "google");
  assert.equal((await admin.providers.get("app_1", "apple")).status, "ready");
  const p = await admin.providers.update("app_1", "apple", { enabled: true, credentials: { servicesId: "dev.anka.web", teamId: "8Q2W4E6R8T", keyId: "A1B2C3D4E5", privateKey: "-----BEGIN PRIVATE KEY-----" } });
  assert.equal(p.enabled, true);
  assert.deepEqual([f.calls.at(-1).init.method, f.calls.at(-1).body], ["PUT", { enabled: true, credentials: { services_id: "dev.anka.web", team_id: "8Q2W4E6R8T", key_id: "A1B2C3D4E5", private_key: "-----BEGIN PRIVATE KEY-----" } }]);
});

test("labels: a value is a string or a list of strings on users, invitations and token claims", async () => {
  const labels = { store: "kadikoy", roles: ["owner", "staff"], none: [] };
  const info = { status: "pending", application: { id: "app_1", name: "Anka" }, email: "deniz@example.com", country: "TR", name: null, profile: {}, inviter_name: null, labels, redirect_url: null, expires_at: "2026-12-17T00:00:00Z", password: { allowed: true, required: false }, user_fields: { fields: {}, custom: [] } };
  const f = mockFetch({
    "/v1/client/app": { status: 500, body: { error: { code: "internal", message: "x" } } },
    "/v1/client/sign_in": { body: { user: { ...user, labels }, ...pair(1) } },
    "/v1/client/invitations/lookup": { body: info },
    "/v1/applications/app_1/users": (c) => ({ status: 201, body: { ...user, labels: c.body.labels } }),
    "/v1/applications/app_1/invitations": (c) => ({ status: 201, body: { id: "inv_eu_1", region: "EU", email: c.body.email, country: "DE", name: null, labels: c.body.labels, profile: {}, redirect_url: null, inviter_name: null, status: "pending" } }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  const signedIn = await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(signedIn.user.labels, labels);
  assert.deepEqual(fox.user.labels.roles, ["owner", "staff"]);
  assert.equal(fox.user.labels.store, "kadikoy");
  assert.deepEqual((await fox.lookupInvitation({ token: "fit_eu_1" })).labels, labels);

  const { eu, jwks, sign } = await keySet();
  const c = await verifyToken(await sign(eu, "eu-v1", claims({ labels })), { jwks, multiApp: true });
  assert.deepEqual(c.labels, labels);
  assert.equal((await verifyToken(await sign(eu, "eu-v1", claims({ labels: { store: "kadikoy" } })), { jwks, multiApp: true })).labels.store, "kadikoy");

  const admin = new FoxLoginAdmin({ secretKey: "fk_live_x", fetch: f });
  const made = await admin.users.create("app_1", { email: "a@b.com", country: "DE", labels });
  assert.deepEqual(f.calls.at(-1).body.labels, labels);
  assert.deepEqual(made.labels, labels);
  const inv = await admin.invitations.create("app_1", { email: "a@b.com", country: "DE", labels });
  assert.deepEqual([f.calls.at(-1).body.labels, inv.labels], [labels, labels]);
});
