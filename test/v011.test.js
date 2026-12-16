import { test } from "node:test";
import assert from "node:assert/strict";
import { FoxLogin } from "../dist/index.js";
import { FoxLoginAdmin } from "../dist/server.js";

// SDK contract 0.11: username sign-in, `locate({username})`, `tokens.verify`, `token_alg` on
// create, `sign_in.username` on update and the organization claim link. HTTP is mocked.

const user = { id: "usr_tr_1", region: "TR", email: "a@b.com", email_verified: true, name: null, country: "TR", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };
const session = { user, session_id: "ses_1", access_token: "at1", refresh_token: "rt1", token_type: "Bearer", expires_in: 600 };
const hosts = { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" };
const err = (status, code) => ({ status, body: { error: { code, message: code } } });

function mockFetch(routes) {
  const calls = [];
  const fn = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 }); // the built-ins
    const method = init.method ?? "GET";
    calls.push({ url, host: u.host, path: u.pathname, method, headers: init.headers ?? {}, body: init.body ? JSON.parse(init.body) : undefined });
    const r = routes[`${method} ${u.pathname}`] ?? routes[u.pathname];
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const { status = 200, body } = typeof r === "function" ? await r(calls.at(-1)) : r;
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  };
  fn.calls = calls;
  fn.all = (path) => calls.filter((c) => c.path === path);
  fn.last = (path) => calls.findLast((c) => c.path === path);
  return fn;
}

const app = (username) => ({ id: "app_1", name: "Anka", region: "EU", sign_in: { password: true, email_code: false, ...(username === undefined ? {} : { username }) }, providers: { google: { enabled: false } }, user_fields: { fields: {}, custom: [] }, country_restriction: { mode: "all", countries: [] } });

test("signIn({identifier}): a username is located as a username when sign_in.username is on, and sent as identifier", async () => {
  const f = mockFetch({
    "/v1/client/app": { body: app(true) },
    "/v1/client/locate": (c) => ({ body: c.body.username === "ece" ? { region: "TR", host: hosts.TR } : { region: "EU", host: hosts.EU } }),
    "/v1/client/sign_in": { body: session },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  assert.equal((await fox.getAppConfig()).sign_in.username, true);
  const r = await fox.signIn({ identifier: " ece ", password: "pw" });
  assert.equal(r.status, "signed_in");
  assert.deepEqual(f.last("/v1/client/locate").body, { username: "ece" });
  const sent = f.last("/v1/client/sign_in");
  assert.deepEqual(sent.body, { identifier: "ece", password: "pw" });
  assert.equal(sent.host, "tr.auth.foxlogin.app");
  // The region of a username is asked once.
  await fox.signIn({ identifier: "ECE", password: "pw" });
  assert.equal(f.all("/v1/client/locate").length, 1);
});

test("signIn({identifier}): an address is located as an email; without sign_in.username nothing is located for a name", async () => {
  const f = mockFetch({
    "/v1/client/app": { body: app(false) },
    "/v1/client/locate": (c) => ({ body: c.body.email ? { region: "TR", host: hosts.TR } : { region: "EU", host: hosts.EU } }),
    "/v1/client/sign_in": (c) => (c.body.identifier === "nobody" ? err(401, "invalid_credentials") : { body: session }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signIn({ identifier: "a@b.com", password: "pw" });
  assert.deepEqual(f.last("/v1/client/locate").body, { email: "a@b.com" });
  assert.deepEqual(f.last("/v1/client/sign_in").body, { identifier: "a@b.com", password: "pw" });
  assert.equal(f.last("/v1/client/sign_in").host, "tr.auth.foxlogin.app");

  await assert.rejects(fox.signIn({ identifier: "nobody", password: "pw" }), (e) => e.status === 401 && e.code === "invalid_credentials");
  assert.equal(f.all("/v1/client/locate").length, 1, "no username locate while sign_in.username is off");
  assert.equal(f.last("/v1/client/sign_in").host, "eu.auth.foxlogin.app");
});

test("signIn({email}) keeps sending email", async () => {
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "EU", host: hosts.EU } },
    "/v1/client/sign_in": { body: { ...session, user: { ...user, id: "usr_eu_1", region: "EU" } } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.deepEqual(f.last("/v1/client/sign_in").body, { email: "a@b.com", password: "pw" });
});

test("locate({username}) returns the region and its host", async () => {
  const f = mockFetch({ "POST /v1/client/locate": { body: { region: "TR", host: "https://tr.auth.foxlogin.app/" } } });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  assert.deepEqual(await fox.locate({ username: "ece" }), { region: "TR", host: "https://tr.auth.foxlogin.app" });
  const c = f.last("/v1/client/locate");
  assert.deepEqual([c.method, c.body, c.headers["x-fox-publishable-key"]], ["POST", { username: "ece" }, "pk_live_eu_x"]);
});

test("admin: tokens.verify, token_alg on create, sign_in.username on update, organization.claimLink", async () => {
  const claims = { sub: "usr_eu_1", app: "app_1", rgn: "EU", sid: "ses_1", exp: 2_000_000_000 };
  const f = mockFetch({
    "POST /v1/applications/app_1/tokens/verify": (c) => (c.body.token === "good" ? { body: { valid: true, alg: "ML-DSA-44", claims } } : err(401, "invalid_token")),
    "POST /v1/applications": (c) => ({ status: 201, body: { id: "app_2", name: c.body.name, region: c.body.region, token_alg: c.body.token_alg ?? "EdDSA" } }),
    "PATCH /v1/applications/app_1": (c) => (c.body.sign_in?.username && !c.body.user_fields ? err(400, "username_field_off") : { body: { id: "app_1", sign_in: { password: true, username: true } } }),
    "POST /v1/claim-link": { body: { claim_url: "https://dashboard.foxlogin.app/claim/clm_1" } },
  });
  const admin = new FoxLoginAdmin({ apiKey: "fk_live_x", fetch: f, baseUrl: "https://api.test" });

  const v = await admin.tokens.verify("app_1", "good");
  assert.deepEqual(v, { valid: true, alg: "ML-DSA-44", claims });
  const vc = f.last("/v1/applications/app_1/tokens/verify");
  assert.deepEqual([vc.method, vc.host, vc.body, vc.headers.authorization], ["POST", "api.test", { token: "good" }, "Bearer fk_live_x"]);
  assert.equal(vc.headers.origin, undefined);
  await assert.rejects(admin.tokens.verify("app_1", "bad"), (e) => e.status === 401 && e.code === "invalid_token");

  const made = await admin.applications.create({ name: "Kuantum", region: "EU", tokenAlg: "ML-DSA-44" });
  assert.equal(made.token_alg, "ML-DSA-44");
  assert.equal(f.last("/v1/applications").body.token_alg, "ML-DSA-44");
  await admin.applications.create({ name: "Kuantum", region: "EU", token_alg: "ML-DSA-44" });
  assert.equal(f.last("/v1/applications").body.token_alg, "ML-DSA-44");
  await admin.applications.create({ name: "Klasik", region: "EU" });
  assert.equal("token_alg" in f.last("/v1/applications").body, false);

  await assert.rejects(admin.applications.update("app_1", { sign_in: { username: true } }), (e) => e.status === 400 && e.code === "username_field_off");
  const up = await admin.applications.update("app_1", { user_fields: { fields: { username: { mode: "required", editable: true } } }, sign_in: { username: true } });
  assert.equal(up.sign_in.username, true);
  const uc = f.last("/v1/applications/app_1");
  assert.deepEqual([uc.method, uc.body.sign_in], ["PATCH", { username: true }]);

  assert.deepEqual(await admin.organization.claimLink(), { claim_url: "https://dashboard.foxlogin.app/claim/clm_1" });
  assert.deepEqual([f.last("/v1/claim-link").method, f.last("/v1/claim-link").body], ["POST", undefined]);
});

test("admin.organization.claimLink passes already_claimed and not_agent_account through", async () => {
  let code = "already_claimed";
  const f = mockFetch({ "POST /v1/claim-link": () => err(code === "already_claimed" ? 409 : 404, code) });
  const admin = new FoxLoginAdmin({ apiKey: "fk_live_x", fetch: f, baseUrl: "https://api.test" });
  await assert.rejects(admin.organization.claimLink(), (e) => e.status === 409 && e.code === "already_claimed");
  code = "not_agent_account";
  await assert.rejects(admin.organization.claimLink(), (e) => e.status === 404 && e.code === "not_agent_account");
});

test("admin.applications.update sends every security setting under the API's names", async () => {
  const f = mockFetch({ "PATCH /v1/applications/app_1": { body: app(false) } });
  const admin = new FoxLoginAdmin({ apiKey: "fk_live_x", fetch: f, baseUrl: "https://api.test" });
  const patch = {
    password: { min_length: 12, require_symbol: true, leaked_check: true },
    lockout: { enabled: true, max_attempts: 5, window_minutes: 15, lock_minutes: 30 },
    session: { lifetime_minutes: 1440, idle_timeout_minutes: null },
    block_disposable_email: true,
    allowed_origins: ["https://shop.example"],
    mfa: { policy: "required", email: true },
    identifiers: { recovery_optional: false },
    sign_up: { mode: "invitation_only" },
    captcha: { enabled: true, mode: "always" },
  };
  await admin.applications.update("app_1", patch);
  const c = f.last("/v1/applications/app_1");
  assert.deepEqual([c.method, c.body], ["PATCH", patch]);
  await admin.applications.update("app_1", { allowed_origins: [] });
  assert.deepEqual(f.last("/v1/applications/app_1").body, { allowed_origins: [] });
});
