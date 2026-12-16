import { test } from "node:test";
import assert from "node:assert/strict";
import { FoxLogin, ErrorCodes } from "../dist/index.js";
import { FoxLoginFrontend } from "../dist/frontend.js";
import { listSocialAccounts, unlinkSocialAccount } from "../dist/social.js";

const user = { id: "usr_tr_1", region: "TR", email: "a@b.com", email_verified: true, name: null, country: "TR", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };
const pair = (n) => ({ session_id: `ses_${n}`, access_token: `at${n}`, refresh_token: `rt${n}`, token_type: "Bearer", expires_in: 600 });
const hosts = { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" };
const err = (status, code, extra = {}) => ({ status, body: { error: { code, message: code, ...extra } } });

function mockFetch(routes) {
  const calls = [];
  const fn = async (url, init = {}) => {
    if (new URL(url).pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 });
    const u = new URL(url);
    const method = init.method ?? "GET";
    calls.push({ url, host: u.host, path: u.pathname, method, init, body: init.body ? JSON.parse(init.body) : undefined });
    const r = routes[`${method} ${u.pathname}`] ?? routes[u.pathname];
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const { status = 200, body } = typeof r === "function" ? await r(calls.at(-1)) : r;
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  };
  fn.calls = calls;
  fn.last = (path) => calls.findLast((c) => c.path === path);
  return fn;
}

function tab() {
  const m = new Map();
  const set = (name, value) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  set("sessionStorage", { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => void m.set(k, String(v)), removeItem: (k) => void m.delete(k) });
  return () => delete globalThis.sessionStorage;
}

test("handleRedirect: email_code_required and social_link_ready come back with ticket and region, calling nothing", async () => {
  const f = mockFetch({});
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  assert.deepEqual(await fox.handleRedirect("https://a.example/cb?fox_status=email_code_required&fox_ticket=fxc_1&fox_region=tr&state=s"), { status: "email_code_required", ticket: "fxc_1", region: "tr" });
  assert.deepEqual(await fox.handleRedirect("https://a.example/cb?fox_status=social_link_ready&fox_ticket=fxc_2&fox_region=eu"), { status: "social_link_ready", ticket: "fxc_2", region: "eu" });
  await assert.rejects(fox.handleRedirect("https://a.example/cb?fox_error=social_account_in_use"), (e) => e.code === ErrorCodes.socialAccountInUse);
  assert.equal(f.calls.length, 0);
});

test("email code: start and finish go to the ticket's region and read each answer", async () => {
  const f = mockFetch({
    "/v1/client/oauth/email_code/start": (c) => (c.body.ticket === "fxc_1" ? { status: 202, body: { status: "code_sent", email: "e•••@anka.io" } } : err(400, "invalid_code")),
    "/v1/client/oauth/email_code": (c) => {
      if (c.body.code !== "481902") return err(400, "invalid_code");
      if (c.body.ticket === "fxc_new") return { body: { status: "country_required", ticket: "fxc_new" } };
      if (c.body.ticket === "fxc_far") return { body: { status: "link_required", ticket: "fxc_far", region: "eu" } };
      return { body: { user, ...pair(1) } };
    },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  assert.deepEqual(await fox.startSocialEmailCode({ ticket: "fxc_1", region: "tr" }), { status: "code_sent", email: "e•••@anka.io" });
  const start = f.last("/v1/client/oauth/email_code/start");
  assert.equal(start.host, "tr.auth.foxlogin.app");
  assert.equal(start.method, "POST");
  assert.deepEqual(start.body, { ticket: "fxc_1" });

  await assert.rejects(fox.finishSocialEmailCode({ ticket: "fxc_1", code: "000000", region: "tr" }), (e) => e.code === "invalid_code");
  assert.deepEqual(await fox.finishSocialEmailCode({ ticket: "fxc_new", code: "481902", region: "tr" }), { status: "country_required", ticket: "fxc_new" });
  assert.deepEqual(await fox.finishSocialEmailCode({ ticket: "fxc_far", code: "481902", region: "tr" }), { status: "link_required", ticket: "fxc_far", region: "eu" });
  const done = await fox.finishSocialEmailCode({ ticket: "fxc_1", code: "481902", country: "TR", region: "tr" });
  assert.equal(done.status, "signed_in");
  const fin = f.last("/v1/client/oauth/email_code");
  assert.equal(fin.host, "tr.auth.foxlogin.app");
  assert.deepEqual(fin.body, { ticket: "fxc_1", code: "481902", country: "TR" });
  assert.equal(fin.init.headers.authorization, undefined);
  assert.equal(await fox.getToken(), "at1");
});

test("native sign-in reads email_code_required", async () => {
  const f = mockFetch({ "/v1/client/oauth/native": { body: { status: "email_code_required", ticket: "fxc_3", region: "eu" } } });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  assert.deepEqual(await fox.signInWithIdToken({ provider: "apple", idToken: "tok", nonce: "n-1234567890abcdef" }), { status: "email_code_required", ticket: "fxc_3", region: "eu" });
});

test("social accounts: list, start, finish, native and unlink use the session", async (t) => {
  t.after(tab());
  const account = { provider: "github", email: "a@b.com", linked_at: "2026-12-16T00:00:00Z", last_used_at: null };
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "GET /v1/client/social_accounts": { body: { data: [account] } },
    "/v1/client/social_accounts/github/start": (c) => ({ body: { url: `https://tr.auth.foxlogin.app/v1/oauth/github/start?state=${c.body.state}&link_token=lt_1`, expires_in: 300 } }),
    "/v1/client/social_accounts/finish": { body: account },
    "/v1/client/social_accounts/native": { body: { ...account, provider: "google" } },
    "DELETE /v1/client/social_accounts/github": { status: 204 },
    "DELETE /v1/client/social_accounts/google": err(409, "last_sign_in_method"),
    "/v1/client/social_accounts/apple/start": err(403, "reauthentication_required", { details: { max_age_seconds: 600, second_factor: true, factors: ["passkey"] } }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signIn({ email: "a@b.com", password: "pw" });

  assert.deepEqual(await fox.listSocialAccounts(), [account]);
  const list = f.last("/v1/client/social_accounts");
  assert.equal(list.method, "GET");
  assert.equal(list.init.headers.authorization, "Bearer at1");
  assert.equal(list.host, "tr.auth.foxlogin.app");

  const s = await fox.startSocialLink({ provider: "github", redirectUri: "https://a.example/cb", state: "st_1" });
  assert.equal(s.expiresIn, 300);
  assert.match(s.url, /link_token=lt_1/);
  const start = f.last("/v1/client/social_accounts/github/start");
  assert.deepEqual(start.body, { redirect_uri: "https://a.example/cb", state: "st_1" });
  assert.equal(start.init.headers.authorization, "Bearer at1");
  // handleRedirect checks the state startSocialLink kept.
  await assert.rejects(fox.handleRedirect("https://a.example/cb?fox_status=social_link_ready&fox_ticket=fxc_9&fox_region=tr&state=other"), (e) => e.code === "invalid_state");
  await fox.startSocialLink({ provider: "github", redirectUri: "https://a.example/cb" });
  const made = f.last("/v1/client/social_accounts/github/start").body.state;
  assert.ok(made && made.length > 10, "a random state is made when none is given");
  const back = await fox.handleRedirect(`https://a.example/cb?fox_status=social_link_ready&fox_ticket=fxc_9&fox_region=tr&state=${made}`);
  assert.deepEqual(back, { status: "social_link_ready", ticket: "fxc_9", region: "tr" });

  assert.deepEqual(await fox.finishSocialLink({ ticket: back.ticket, region: back.region }), account);
  const fin = f.last("/v1/client/social_accounts/finish");
  assert.deepEqual(fin.body, { ticket: "fxc_9" });
  assert.equal(fin.host, "tr.auth.foxlogin.app");
  assert.equal(fin.init.headers.authorization, "Bearer at1");
  await fox.finishSocialLink({ ticket: "fxc_9" });
  assert.equal(f.last("/v1/client/social_accounts/finish").init.headers.authorization, "Bearer at1");

  assert.equal((await fox.linkSocialNative({ provider: "google", idToken: "tok", nonce: "n-1" })).provider, "google");
  const nat = f.last("/v1/client/social_accounts/native");
  assert.deepEqual(nat.body, { provider: "google", id_token: "tok", nonce: "n-1" });
  assert.equal(nat.init.headers.authorization, "Bearer at1");
  await assert.rejects(fox.linkSocialNative({ provider: "github", idToken: "tok", nonce: "n-1" }), { code: "invalid_provider", status: 0 });

  assert.equal(await fox.unlinkSocialAccount({ provider: "github" }), undefined);
  const del = f.last("/v1/client/social_accounts/github");
  assert.equal(del.method, "DELETE");
  assert.equal(del.init.headers.authorization, "Bearer at1");
  await assert.rejects(fox.unlinkSocialAccount({ provider: "google" }), (e) => e.code === ErrorCodes.lastSignInMethod && e.status === 409);
  await assert.rejects(fox.startSocialLink({ provider: "apple", redirectUri: "https://a.example/cb" }), (e) => e.code === "reauthentication_required" && e.details.factors[0] === "passkey");
});

test("social accounts need a session; frontend core reaches them through the functions", async () => {
  let sent = 0;
  const f = new FoxLoginFrontend({ publishableKey: "pk_live_eu_x", fetch: async () => { sent++; return new Response("", { status: 404 }); }, regionHosts: hosts });
  assert.equal(f.listSocialAccounts, undefined);
  await assert.rejects(listSocialAccounts(f), { code: "signed_out" });
  await assert.rejects(unlinkSocialAccount(f, { provider: "github" }), { code: "signed_out" });
  assert.equal(sent, 0);
});
