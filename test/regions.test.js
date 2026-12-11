import { test } from "node:test";
import assert from "node:assert/strict";
import { FoxLogin, FoxLoginError } from "../dist/index.js";

// Two regions answer. The publishable key is an EU key (the entry host is EU); the account
// lives in TR. A TR access token is not valid at the EU host (the regions sign with their own
// keys), so EU answers every call made with it `401 invalid_token`, as the server does.
const EU = "eu.auth.foxlogin.app";
const TR = "tr.auth.foxlogin.app";
const hosts = { EU: `https://${EU}`, TR: `https://${TR}` };
const b64u = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
const jwt = (claims) => `${b64u({ alg: "EdDSA", kid: "tr-v1" })}.${b64u(claims)}.sig`;
const trUser = { id: "usr_tr_1", region: "TR", email: "elif@example.com", email_verified: true, name: "Elif", country: "TR", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };
const token = (n) => jwt({ sub: "usr_tr_1", rgn: "TR", sid: "ses_tr_1", n });
const pair = (n) => ({ session_id: "ses_tr_1", access_token: token(n), refresh_token: `rt${n}`, token_type: "Bearer", expires_in: 600 });

/** A fake network with an EU and a TR region; `wrongRegion`: EU answers 409 wrong_region instead of 401. */
function twoRegions({ wrongRegion = false } = {}) {
  const calls = [];
  const json = (status, body) => new Response(status === 204 ? null : JSON.stringify(body), { status });
  const fn = async (url, init = {}) => {
    if (new URL(url).pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 }); // a server without discovery: the built-ins
    const u = new URL(url);
    const auth = init.headers?.authorization;
    const body = init.body ? JSON.parse(init.body) : undefined;
    calls.push({ host: u.host, path: u.pathname, method: init.method, auth });
    if (u.pathname === "/v1/client/app") return json(200, { regions: { hosts, countries: { TR: "TR" }, default: "EU" } });
    if (u.pathname === "/v1/client/locate") return json(200, { region: "TR", host: hosts.TR });
    const afterSignIn = auth || ["/v1/client/token", "/v1/client/sign_out"].includes(u.pathname);
    if (u.host === EU && afterSignIn) {
      return wrongRegion
        ? json(409, { error: { code: "wrong_region", message: "The account is stored in another region.", region: "EU", details: { region: "TR", host: hosts.TR } } })
        : json(401, { error: { code: "invalid_token", message: "The access token is invalid or expired." } });
    }
    assert.equal(u.host, TR, `${u.pathname} reached ${u.host}`);
    switch (`${init.method} ${u.pathname}`) {
      case "POST /v1/client/sign_in": return json(200, { status: "mfa_required", mfa_token: "mfa_1", factors: ["totp"] });
      case "POST /v1/client/sign_in/mfa": return json(200, { user: trUser, ...pair(1) });
      case "GET /v1/client/profile": return json(200, { ...trUser, has_password: true });
      case "PATCH /v1/client/profile": return json(200, { ...trUser, name: body.name });
      case "POST /v1/client/step_up": return json(200, { session_id: "ses_tr_1", access_token: token(2), expires_in: 600, auth_time: 1, amr: ["pwd"], mfa: false });
      case "POST /v1/client/mfa/totp/setup": return json(200, { secret: "S", otpauth_url: "otpauth://x" });
      case "POST /v1/client/mfa/totp/enable": return json(200, { recovery_codes: ["r1"] });
      case "POST /v1/client/mfa/sms/setup": return json(202, { status: "code_sent" });
      case "POST /v1/client/password": return json(200, { status: "password_changed", sessions_revoked: 0 });
      case "GET /v1/client/sessions": return json(200, { data: [] });
      case "POST /v1/client/sessions/revoke_others": return json(200, { revoked: 0 });
      case "POST /v1/client/passkeys/register/start": return json(200, { passkey_token: "pk_1", options: { publicKey: {} }, expires_in: 300 });
      case "GET /v1/client/passkeys": return json(200, { data: [] });
      case "POST /v1/client/token": return json(200, pair(3));
      case "POST /v1/client/sign_out": return json(204);
      default: return json(404, { error: { code: "not_found", message: `${init.method} ${u.pathname}` } });
    }
  };
  fn.calls = calls;
  return fn;
}

/** Every call the signed-in account makes; each must reach the TR host. */
async function useAccount(fox) {
  await fox.getProfile();
  await fox.updateProfile({ name: "Elif K." });
  await fox.stepUp({ password: "pw" });
  await fox.setupTotp();
  await fox.enableTotp({ code: "123456" });
  await fox.setupSmsMfa({ phone: "+905321234567" });
  await fox.changePassword({ currentPassword: "pw", newPassword: "a-new-password" });
  await fox.listSessions();
  await fox.revokeOtherSessions();
  await fox.startPasskeyRegistration();
  await fox.listPasskeys();
  assert.ok(await fox.refresh(), "refresh keeps the session");
  assert.equal(fox.state.status, "signed_in");
  await fox.signOut();
}

const signedInCalls = (f) => f.calls.filter((c) => c.auth || ["/v1/client/token", "/v1/client/sign_out"].includes(c.path));

function storageWith(session) {
  const m = new Map([["foxlogin:pk_live_eu_x", JSON.stringify(session)]]);
  return { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), remove: (k) => void m.delete(k) };
}

test("a TR account signed in through the EU key: every call after sign-in goes to TR", async () => {
  const f = twoRegions();
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  assert.equal((await fox.signIn({ email: "elif@example.com", password: "pw" })).status, "mfa_required");
  await fox.verifyMfa({ mfaToken: "mfa_1", code: "123456" });
  assert.equal(await fox.accountHost(), hosts.TR);
  await useAccount(fox);
  assert.ok(signedInCalls(f).length >= 13);
  assert.deepEqual([...new Set(signedInCalls(f).map((c) => c.host))], [TR]);
});

test("a stored TR session whose host is the EU entry host is used at TR, not at EU", async () => {
  // Kept by an earlier version: the host the sign-in went to (EU), the account in TR.
  const f = twoRegions();
  const stored = { host: hosts.EU, user: trUser, ...pair(0), expires_at: Date.now() + 600_000 };
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage: storageWith(stored) });
  await useAccount(fox);
  assert.deepEqual([...new Set(signedInCalls(f).map((c) => c.host))], [TR]);
});

test("without a region on the user, the token's rgn claim (then the usr_tr_ id) names the region", async () => {
  for (const [user, access] of [
    [{ ...trUser, region: undefined }, token(0)],
    [{ ...trUser, region: "" }, "opaque-token"],
  ]) {
    const f = twoRegions();
    const stored = { user, ...pair(0), access_token: access, expires_at: Date.now() + 600_000 };
    const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage: storageWith(stored) });
    await fox.stepUp({ password: "pw" });
    await fox.setupTotp();
    assert.deepEqual([...new Set(signedInCalls(f).map((c) => c.host))], [TR]);
  }
});

test("a call after sign-in that reaches the wrong region follows 409 wrong_region once and remembers the host", async () => {
  // Nothing names the region (an older session): the entry host answers wrong_region.
  const f = twoRegions({ wrongRegion: true });
  const stored = { host: hosts.EU, user: { ...trUser, id: "usr_1", region: "" }, ...pair(0), access_token: "opaque-token", expires_at: Date.now() + 600_000 };
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage: storageWith(stored) });
  await fox.stepUp({ password: "pw" });
  assert.deepEqual(signedInCalls(f).map((c) => c.host), [EU, TR]);
  await fox.setupTotp();
  assert.deepEqual(signedInCalls(f).map((c) => c.host), [EU, TR, TR], "the learned host is used directly");
  // An error other than wrong_region is not retried.
  await assert.rejects(new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: twoRegions(), storage: storageWith(stored) }).stepUp({ password: "pw" }), (e) => e instanceof FoxLoginError && e.code === "invalid_token");
});

test("an EU account with a baseUrl override stays on that host", async () => {
  const calls = [];
  const f = async (url, init = {}) => {
      if (new URL(url).pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 }); // a server without discovery: the built-ins
    calls.push(new URL(url).origin);
    return new Response(JSON.stringify({ secret: "S", otpauth_url: "otpauth://x" }), { status: 200 });
  };
  const stored = { user: { ...trUser, id: "usr_eu_1", region: "EU", country: "DE" }, ...pair(0), expires_at: Date.now() + 600_000 };
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", baseUrl: "http://localhost:8081/", fetch: f, storage: storageWith(stored) });
  await fox.setupTotp();
  assert.deepEqual(calls, ["http://localhost:8081"]);
});
