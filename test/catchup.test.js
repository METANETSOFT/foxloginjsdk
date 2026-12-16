import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { FoxLogin, FoxLoginError, refusalOf } from "../dist/index.js";

const user = { id: "usr_eu_1", region: "EU", email: "a@b.com", email_verified: true, name: null, country: "DE", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };
const trUser = { ...user, id: "usr_tr_1", region: "TR", country: "TR" };
const pair = (n) => ({ session_id: `ses_${n}`, access_token: `at${n}`, refresh_token: `rt${n}`, token_type: "Bearer", expires_in: 600 });
const hosts = { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" };
const err = (status, code, extra = {}, headers) => ({ status, headers, body: { error: { code, message: code, ...extra } } });
const s256 = (v) => createHash("sha256").update(v).digest("base64url");

function mockFetch(routes) {
  const calls = [];
  const fn = async (url, init = {}) => {
    if (new URL(url).pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 }); // a server without discovery: the built-ins
    const u = new URL(url);
    const method = init.method ?? "GET";
    calls.push({ url, host: u.host, path: u.pathname, method, init, body: init.body ? JSON.parse(init.body) : undefined });
    const r = routes[`${method} ${u.pathname}`] ?? routes[u.pathname];
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const { status = 200, body, headers } = typeof r === "function" ? await r(calls.at(-1)) : r;
    return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
  };
  fn.calls = calls;
  fn.last = (path) => calls.findLast((c) => c.path === path);
  fn.count = (path) => calls.filter((c) => c.path === path).length;
  return fn;
}

/** A browser: `document`, a `localStorage` shared by tabs and one `sessionStorage` per tab. */
function browser() {
  const kv = () => {
    const m = new Map();
    return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => void m.set(k, String(v)), removeItem: (k) => void m.delete(k), size: () => m.size };
  };
  const local = kv();
  const set = (name, value) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  set("document", {});
  set("localStorage", local);
  const tab = () => set("sessionStorage", kv());
  tab();
  const nav = { assigned: "" };
  set("location", { assign: (u) => (nav.assigned = u), href: "" });
  return { local, tab, nav, close: () => { for (const n of ["document", "localStorage", "sessionStorage", "location"]) delete globalThis[n]; } };
}

async function signedIn(f, n = 1, storage) {
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts, ...(storage ? { storage } : {}) });
  await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.equal(await fox.getToken(), `at${n}`);
  return fox;
}

test("magic link: the link is bound to the browser that asked (S256), and a browser that did not ask is told so", async (t) => {
  const b = browser();
  t.after(b.close);
  let challenge = null;
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in/magic_link": (c) => {
      challenge = c.body.code_challenge;
      return { status: 202, body: { status: "link_sent" } };
    },
    "/v1/client/sign_in/magic_link/verify": (c) => {
      if (c.body.token !== "fxm_1") return err(400, "invalid_link");
      if (!c.body.code_verifier || s256(c.body.code_verifier) !== challenge) return err(400, "link_other_browser");
      return { body: { user: trUser, ...pair(8) } };
    },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  assert.deepEqual(await fox.sendMagicLink({ email: "elif@example.com", redirectUri: "https://a.example/cb" }), { status: "link_sent" });
  const sent = f.last("/v1/client/sign_in/magic_link");
  assert.deepEqual(Object.keys(sent.body).sort(), ["code_challenge", "email", "redirect_uri"]);
  assert.match(sent.body.code_challenge, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(sent.host, "tr.auth.foxlogin.app");
  // Asking again within the life of a link keeps the verifier, so the first link still works.
  await fox.sendMagicLink({ email: "elif@example.com", redirectUri: "https://a.example/cb" });
  assert.equal(f.last("/v1/client/sign_in/magic_link").body.code_challenge, sent.body.code_challenge);

  // Another browser (its own storage, no verifier): a typed result, nothing thrown, not signed in.
  const other = browser();
  const stranger = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  assert.deepEqual(await stranger.handleRedirect("https://a.example/cb?fox_magic=fxm_1&fox_region=tr"), { status: "link_other_browser" });
  assert.equal("code_verifier" in f.last("/v1/client/sign_in/magic_link/verify").body, false);
  assert.equal(stranger.user, null);
  other.close();

  // The asking browser, in a new tab (the email client opens one) and a fresh SDK instance.
  for (const n of ["document", "localStorage", "location"]) Object.defineProperty(globalThis, n, { value: n === "localStorage" ? b.local : n === "document" ? {} : { href: "" }, configurable: true, writable: true });
  b.tab();
  const tab = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  const r = await tab.handleRedirect("https://a.example/cb?fox_magic=fxm_1&fox_region=tr");
  assert.equal(r.status, "signed_in");
  const v = f.last("/v1/client/sign_in/magic_link/verify");
  assert.equal(s256(v.body.code_verifier), sent.body.code_challenge);
  assert.equal(v.host, "tr.auth.foxlogin.app");
  assert.equal(await tab.getToken(), "at8");
  // Used: the verifier is forgotten, the next request makes a new one.
  await fox.sendMagicLink({ email: "elif@example.com", redirectUri: "https://a.example/cb" });
  assert.notEqual(f.last("/v1/client/sign_in/magic_link").body.code_challenge, sent.body.code_challenge);
  await assert.rejects(tab.signInWithMagicLink({ token: "fxm_used", region: "tr" }), (e) => e instanceof FoxLoginError && e.code === "invalid_link");
});

test("magic link: the code from the email signs the asking browser in; without storage the instance keeps the verifier", async () => {
  let challenge = null;
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in/magic_link": (c) => {
      challenge = c.body.code_challenge;
      return { status: 202, body: { status: "link_sent" } };
    },
    "/v1/client/sign_in/magic_link/code": (c) => {
      if (s256(c.body.code_verifier) !== challenge) return err(400, "invalid_code");
      if (c.body.code === "000000") return err(429, "too_many_wrong_codes", { retryable: true }, { "retry-after": "60" });
      return c.body.code === "482913" ? { body: { status: "mfa_required", mfa_token: "mfa_m", factors: ["totp"] } } : err(400, "invalid_code");
    },
  });
  // Node: no document, no web storage.
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  // Nothing asked for yet: refused locally, nothing sent.
  await assert.rejects(fox.signInWithMagicLinkCode({ email: "elif@example.com", code: "482913" }), (e) => e.code === "magic_link_not_started" && e.status === 0);
  assert.equal(f.count("/v1/client/sign_in/magic_link/code"), 0);
  await fox.sendMagicLink({ email: "elif@example.com", redirectUri: "https://a.example/cb" });
  await assert.rejects(fox.signInWithMagicLinkCode({ email: "elif@example.com", code: "111111" }), (e) => e.code === "invalid_code");
  await assert.rejects(fox.signInWithMagicLinkCode({ email: "elif@example.com", code: "000000" }), (e) => {
    assert.deepEqual(refusalOf(e), { code: "too_many_wrong_codes", retryAfter: 60 });
    return true;
  });
  const r = await fox.signInWithMagicLinkCode({ email: "elif@example.com", code: "482913" });
  assert.deepEqual(r, { status: "mfa_required", mfaToken: "mfa_m", factors: ["totp"] });
  const sent = f.last("/v1/client/sign_in/magic_link/code");
  assert.deepEqual(Object.keys(sent.body).sort(), ["code", "code_verifier", "email"]);
  assert.equal(sent.host, "tr.auth.foxlogin.app");
  // An application that keeps the verifier itself passes the pair in.
  const own = "v".repeat(43);
  await fox.sendMagicLink({ email: "elif@example.com", redirectUri: "https://a.example/cb", codeChallenge: s256(own) });
  assert.equal(f.last("/v1/client/sign_in/magic_link").body.code_challenge, s256(own));
  await fox.signInWithMagicLinkCode({ email: "elif@example.com", code: "482913", codeVerifier: own });
  assert.equal(f.last("/v1/client/sign_in/magic_link/code").body.code_verifier, own);
});

test("social sign-in: link_required comes back as a result and is finished with a code or with a session", async (t) => {
  const b = browser();
  t.after(b.close);
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user: trUser, ...pair(1) } },
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/oauth/link/start": (c) => (c.body.ticket === "fxc_1" ? { status: 202, body: { status: "code_sent" } } : err(400, "invalid_code")),
    "/v1/client/oauth/link": (c) => {
      const bearer = c.init.headers.authorization;
      if (c.body.ticket !== "fxc_1") return err(400, "invalid_code");
      if (c.body.code === undefined && !bearer) return err(400, "proof_required");
      if (c.body.code === undefined) return bearer === "Bearer at1" ? { body: { user: trUser, ...pair(3) } } : err(403, "not_this_account");
      return c.body.code === "481902" ? { body: { user: trUser, ...pair(2) } } : err(400, "invalid_code");
    },
    "/v1/client/oauth/complete": { body: { status: "link_required", ticket: "fxc_2", region: "tr" } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signInWithProvider({ provider: "github", redirectUri: "https://a.example/cb" });
  const state = new URL(b.nav.assigned).searchParams.get("state");
  const r = await fox.handleRedirect(`https://a.example/cb?fox_status=link_required&fox_ticket=fxc_1&fox_region=tr&state=${state}`);
  assert.deepEqual(r, { status: "link_required", ticket: "fxc_1", region: "tr" });
  assert.equal(f.calls.length, 0, "the return itself calls nothing");

  // Way 1: a code to the address of the existing account, on the host of fox_region.
  assert.deepEqual(await fox.sendLinkCode({ ticket: r.ticket, region: r.region }), { status: "code_sent" });
  assert.equal(f.last("/v1/client/oauth/link/start").host, "tr.auth.foxlogin.app");
  assert.deepEqual(f.last("/v1/client/oauth/link/start").body, { ticket: "fxc_1" });
  await assert.rejects(fox.linkAccount({ ticket: r.ticket, region: r.region, code: "000000" }), (e) => e.code === "invalid_code");
  const done = await fox.linkAccount({ ticket: r.ticket, region: r.region, code: "481902" });
  assert.equal(done.status, "signed_in");
  const linked = f.last("/v1/client/oauth/link");
  assert.deepEqual(linked.body, { ticket: "fxc_1", code: "481902" });
  assert.equal(linked.host, "tr.auth.foxlogin.app");
  assert.equal(linked.init.headers.authorization, undefined, "a code is the proof: no session is sent with it");
  assert.equal(await fox.getToken(), "at2");
  await fox.signOut();

  // Way 2: no code, the session of that account is the proof.
  await assert.rejects(fox.linkAccount({ ticket: "fxc_1", region: "tr" }), (e) => e.code === "signed_out" && e.status === 401);
  await fox.signIn({ email: "a@b.com", password: "pw" });
  const bySession = await fox.linkAccount({ ticket: "fxc_1", region: "tr" });
  assert.equal(bySession.status, "signed_in");
  assert.deepEqual(f.last("/v1/client/oauth/link").body, { ticket: "fxc_1" });
  assert.equal(f.last("/v1/client/oauth/link").init.headers.authorization, "Bearer at1");
  assert.equal(await fox.getToken(), "at3");

  // A new provider user whose address turns out to be taken: the same result from the last step.
  assert.deepEqual(await fox.completeGoogleSignUp({ ticket: "fxc_0", country: "TR" }), { status: "link_required", ticket: "fxc_2", region: "tr" });
});

test("step-up: the factor is sent only when given, and an SMS code is asked for with the session", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/mfa/sms/send": { status: 202, body: { status: "code_sent" } },
    "/v1/client/step_up": (c) => ({ body: { session_id: "ses_1", access_token: "at_up", expires_in: 600, auth_time: 1765400000, amr: ["pwd", c.body.factor ?? "totp", "mfa"], mfa: true } }),
  });
  const fox = await signedIn(f);
  assert.deepEqual(await fox.sendStepUpSmsCode(), { status: "code_sent" });
  const sms = f.last("/v1/client/mfa/sms/send");
  assert.equal(sms.init.headers.authorization, "Bearer at1");
  assert.equal(sms.host, "eu.auth.foxlogin.app");
  const r = await fox.stepUp({ code: "123456", factor: "sms" });
  assert.deepEqual(f.last("/v1/client/step_up").body, { code: "123456", factor: "sms" });
  assert.deepEqual(r, { authTime: 1765400000, amr: ["pwd", "sms", "mfa"], mfa: true });
  await fox.stepUp({ code: "123456", factor: "totp" });
  assert.deepEqual(f.last("/v1/client/step_up").body, { code: "123456", factor: "totp" });
  await fox.stepUp({ code: "123456" });
  assert.deepEqual(f.last("/v1/client/step_up").body, { code: "123456" });
  await fox.stepUp({ password: "pw" });
  assert.deepEqual(f.last("/v1/client/step_up").body, { password: "pw" });
  const out = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await assert.rejects(out.sendStepUpSmsCode(), (e) => e.code === "signed_out");
});

test("email codes as a second factor: sign-in step, enrolment (also during mfa_setup_required), step-up, removal", async () => {
  const f = mockFetch({
    "/v1/client/sign_in": { body: { status: "mfa_required", mfa_token: "mfa_e", factors: ["totp", "email"] } },
    "/v1/client/sign_in/mfa/email": (c) => ({ status: 202, body: c.body.mfa_token === "mfa_e" ? { status: "code_sent" } : {} }),
    "/v1/client/sign_in/mfa": (c) => (c.body.factor === "email" && c.body.code === "111111" ? { body: { user, ...pair(1) } } : err(400, "invalid_mfa_code")),
    "/v1/client/mfa/email/setup": { status: 202, body: { status: "code_sent" } },
    "/v1/client/mfa/email/enable": (c) => ({ body: c.body.mfa_token ? { factor: "email", user, ...pair(2) } : { factor: "email" } }),
    "/v1/client/mfa/email/send": { status: 202, body: { status: "code_sent" } },
    "/v1/client/mfa/email/remove": { status: 204 },
    "/v1/client/step_up": (c) => ({ body: { session_id: "ses_1", access_token: "at_up", expires_in: 600, auth_time: 1765400000, amr: ["pwd", c.body.factor, "mfa"], mfa: true } }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  const r = await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(r.factors, ["totp", "email"]);
  assert.deepEqual(await fox.sendMfaEmailCode({ mfaToken: r.mfaToken }), { status: "code_sent" });
  assert.deepEqual(f.last("/v1/client/sign_in/mfa/email").body, { mfa_token: "mfa_e" });
  assert.equal(f.last("/v1/client/sign_in/mfa/email").host, "eu.auth.foxlogin.app");
  assert.equal((await fox.verifyMfa({ mfaToken: r.mfaToken, code: "111111", factor: "email" })).id, "usr_eu_1");
  assert.deepEqual(f.last("/v1/client/sign_in/mfa").body, { mfa_token: "mfa_e", code: "111111", factor: "email" });

  assert.deepEqual(await fox.setupEmailMfa(), { status: "code_sent" });
  assert.deepEqual(f.last("/v1/client/mfa/email/setup").body, {});
  assert.equal(f.last("/v1/client/mfa/email/setup").init.headers.authorization, "Bearer at1");
  assert.deepEqual(await fox.enableEmailMfa({ code: "222222" }), { factor: "email", user: null });
  assert.deepEqual(await fox.sendEmailMfaCode(), { status: "code_sent" });
  const up = await fox.stepUp({ code: "333333", factor: "email" });
  assert.deepEqual(f.last("/v1/client/step_up").body, { code: "333333", factor: "email" });
  assert.deepEqual(up.amr, ["pwd", "email", "mfa"]);
  await fox.removeEmailMfa({ code: "444444" });
  assert.deepEqual(f.last("/v1/client/mfa/email/remove").body, { code: "444444" });

  // During mfa_setup_required the mfaToken stands in for the access token and enabling signs in.
  const fox2 = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox2.setupEmailMfa({ mfaToken: "mfa_setup" });
  assert.deepEqual(f.last("/v1/client/mfa/email/setup").body, { mfa_token: "mfa_setup" });
  assert.equal(f.last("/v1/client/mfa/email/setup").init.headers.authorization, undefined);
  assert.equal((await fox2.enableEmailMfa({ code: "222222", mfaToken: "mfa_setup" })).user.id, "usr_eu_1");
  assert.equal(await fox2.getToken(), "at2");
});

test("own account: change the password, list and end sessions, read the two-factor status", async () => {
  const twoFactor = { enabled: true, factors: ["totp", "passkey"], totp: true, sms: false, passkeys: 2, required: false, passed: true };
  const sessions = [
    { id: "ses_1", current: true, method: "password", ip: "203.0.113.7", user_agent: "Firefox", created_at: "2026-12-10T08:00:00Z", last_active_at: "2026-12-11T09:00:00Z", expires_at: "2027-01-09T08:00:00Z" },
    { id: "ses_9", current: false, method: "google", ip: null, user_agent: null, created_at: "2026-12-01T08:00:00Z", last_active_at: null, expires_at: "2026-12-31T08:00:00Z" },
  ];
  let wrong = false;
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/profile": { body: { ...user, has_password: true, two_factor: twoFactor } },
    "/v1/client/password": (c) => (wrong ? err(401, "invalid_token") : c.body.current_password === "old-pw" ? { body: { status: "password_changed", sessions_revoked: 2 } } : err(401, "invalid_credentials")),
    "GET /v1/client/sessions": { body: { data: sessions } },
    "/v1/client/sessions/revoke_others": { body: { revoked: 1 } },
    "DELETE /v1/client/sessions/ses_9": { status: 204 },
    "DELETE /v1/client/sessions/ses_1": { status: 204 },
    "DELETE /v1/client/sessions/ses_gone": err(404, "not_found"),
  });
  const fox = await signedIn(f);
  const me = await fox.getProfile();
  assert.deepEqual(me.two_factor, twoFactor);
  assert.equal(me.has_password, true);
  assert.deepEqual(fox.user.two_factor, twoFactor);

  assert.deepEqual(await fox.changePassword({ currentPassword: "old-pw", newPassword: "new-password-1" }), { sessionsRevoked: 2 });
  const cp = f.last("/v1/client/password");
  assert.equal(cp.method, "POST");
  assert.deepEqual(cp.body, { current_password: "old-pw", new_password: "new-password-1" });
  assert.equal(cp.init.headers.authorization, "Bearer at1");
  // An account without a password sends only the new one (the server asks for fresh proof).
  await assert.rejects(fox.changePassword({ newPassword: "new-password-1" }), (e) => e.code === "invalid_credentials");
  assert.deepEqual(f.last("/v1/client/password").body, { new_password: "new-password-1" });
  assert.equal(fox.state.status, "signed_in", "a wrong current password does not sign out");

  assert.deepEqual(await fox.listSessions(), sessions);
  assert.equal(f.last("/v1/client/sessions").method, "GET");
  assert.deepEqual(await fox.revokeOtherSessions(), { revoked: 1 });
  assert.equal(f.last("/v1/client/sessions/revoke_others").method, "POST");
  assert.equal(await fox.revokeSession({ id: "ses_9" }), undefined);
  assert.equal(f.last("/v1/client/sessions/ses_9").method, "DELETE");
  assert.equal(fox.state.status, "signed_in");
  await assert.rejects(fox.revokeSession({ id: "ses_gone" }), (e) => e.code === "not_found" && e.status === 404);

  // Ending the session this browser uses signs out locally; no sign_out call is needed.
  const seen = [];
  fox.onChange((s) => seen.push(s.status));
  await fox.revokeSession({ id: "ses_1" });
  assert.deepEqual(seen, ["signed_out"]);
  assert.equal(await fox.getToken(), null);
  assert.equal(f.count("/v1/client/sign_out"), 0);

  // The fifth wrong try ended the session on the server: the SDK forgets it too.
  const again = await signedIn(f);
  wrong = true;
  await assert.rejects(again.changePassword({ currentPassword: "x", newPassword: "new-password-1" }), (e) => e.code === "invalid_token" && e.status === 401);
  assert.equal(again.state.status, "signed_out");
  const out = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  for (const call of [() => out.listSessions(), () => out.revokeOtherSessions(), () => out.revokeSession({ id: "ses_9" }), () => out.changePassword({ newPassword: "new-password-1" })]) {
    await assert.rejects(call(), (e) => e.code === "signed_out");
  }
});

test("refusalOf: the refusals a screen has its own text for, with their facts", async () => {
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "EU", host: hosts.EU } },
    "/v1/client/sign_up": err(403, "sign_ups_paused"),
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/passkeys/register/start": err(403, "reauthentication_required", { details: { max_age_seconds: 600, second_factor: true } }),
    "/v1/client/step_up": err(429, "mfa_locked", { retryable: true }, { "retry-after": "300" }),
    "/v1/client/mfa/sms/send": err(429, "sms_limit_reached", { retryable: true }, { "retry-after": "7200" }),
    "/v1/client/sign_in/mfa/sms": err(429, "too_many_wrong_codes", { retryable: true }, { "retry-after": "61" }),
    "/v1/client/app": { body: { id: "app_1", name: "A", region: "eu", sign_in: { password: true, email_code: false }, providers: { google: { enabled: false } }, user_fields: { fields: {}, custom: [] }, country_restriction: { mode: "all", countries: [] } } },
  });
  const fox = await signedIn(f);
  const caught = async (p) => p.then(() => assert.fail("did not throw"), (e) => e);
  assert.deepEqual(refusalOf(await caught(fox.signUp({ email: "n@b.com", password: "a-long-password", country: "DE" }))), { code: "sign_ups_paused" });
  assert.deepEqual(refusalOf(await caught(fox.startPasskeyRegistration())), { code: "reauthentication_required", maxAgeSeconds: 600, secondFactor: true });
  assert.deepEqual(refusalOf(await caught(fox.stepUp({ code: "000000" }))), { code: "mfa_locked", retryAfter: 300 });
  assert.deepEqual(refusalOf(await caught(fox.sendStepUpSmsCode())), { code: "sms_limit_reached", retryAfter: 7200 });
  assert.deepEqual(refusalOf(await caught(fox.sendMfaSmsCode({ mfaToken: "mfa_x" }))), { code: "too_many_wrong_codes", retryAfter: 61 });
  // The dashboard's API (the gateway) refuses a session that skipped the second step.
  const gateway = new FoxLoginError({ status: 403, code: "second_factor_not_passed", message: "x" });
  assert.deepEqual(refusalOf(gateway), { code: "second_factor_not_passed" });
  // Missing facts get safe values; other errors and non-errors are not refusals.
  assert.deepEqual(refusalOf(new FoxLoginError({ status: 403, code: "reauthentication_required", message: "x" })), { code: "reauthentication_required", maxAgeSeconds: 600, secondFactor: false });
  assert.deepEqual(refusalOf(new FoxLoginError({ status: 429, code: "mfa_locked", message: "x" })), { code: "mfa_locked", retryAfter: null });
  assert.equal(refusalOf(new FoxLoginError({ status: 400, code: "invalid_code", message: "x" })), null);
  assert.equal(refusalOf(new Error("sign_ups_paused")), null);
  assert.equal(refusalOf({ code: "sign_ups_paused" }), null);
});

test("step-up: a recovery code and a passkey; then the password changes with the fresh token", async () => {
  const options = { publicKey: { challenge: "Y2hhbA", rpId: "shop.example.com", allowCredentials: [] } };
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/step_up": (c) => ({ body: { session_id: "ses_1", access_token: "at_rc", expires_in: 600, auth_time: 1765400000, amr: ["pwd", "recovery", "mfa"], mfa: true } }),
    "/v1/client/step_up/passkey": { body: { passkey_token: "pkc_up", options, expires_in: 300 } },
    "/v1/client/step_up/passkey/verify": { body: { session_id: "ses_1", access_token: "at_pk", expires_in: 600, auth_time: 1765400001, amr: ["pwd", "passkey", "mfa"], mfa: true } },
    "/v1/client/password": (c) => (c.init.headers.authorization === "Bearer at_pk" ? { body: { status: "password_changed", sessions_revoked: 1 } } : err(403, "reauthentication_required", { details: { second_factor: true, factors: ["passkey"] } })),
  });
  const fox = await signedIn(f);
  await fox.stepUp({ code: "k7d2-9xqp-4mzt", factor: "recovery_code" });
  assert.deepEqual(f.last("/v1/client/step_up").body, { code: "k7d2-9xqp-4mzt", factor: "recovery_code" });
  assert.equal(await fox.getToken(), "at_rc");

  // Without a fresh second factor the change is refused with the factors the user can use.
  await assert.rejects(fox.changePassword({ currentPassword: "old-pw", newPassword: "new-password-1" }), (e) => e.code === "reauthentication_required" && e.details.factors[0] === "passkey");

  // A runtime without WebAuthn: the low-level calls still work.
  delete globalThis.PublicKeyCredential;
  await assert.rejects(fox.stepUpWithPasskey(), (e) => e.code === "passkeys_unsupported");
  assert.deepEqual(await fox.startPasskeyStepUp(), { passkeyToken: "pkc_up", options, expiresIn: 300 });
  assert.equal(f.last("/v1/client/step_up/passkey").init.headers.authorization, "Bearer at_rc");

  // A browser: the prompt runs and the answer goes to …/verify; the session takes the new token.
  globalThis.PublicKeyCredential = { parseRequestOptionsFromJSON: (o) => ({ parsed: "get", ...o }) };
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { credentials: { get: async () => ({ toJSON: () => ({ id: "cred-up", type: "public-key" }) }) } } });
  const up = await fox.stepUpWithPasskey();
  assert.deepEqual(up, { authTime: 1765400001, amr: ["pwd", "passkey", "mfa"], mfa: true });
  assert.deepEqual(f.last("/v1/client/step_up/passkey/verify").body, { passkey_token: "pkc_up", credential: { id: "cred-up", type: "public-key" } });
  assert.equal(await fox.getToken(), "at_pk");
  assert.deepEqual(await fox.changePassword({ currentPassword: "old-pw", newPassword: "new-password-1" }), { sessionsRevoked: 1 });
  delete globalThis.PublicKeyCredential;
});
