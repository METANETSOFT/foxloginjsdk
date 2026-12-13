import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { FoxLogin, FoxLoginError } from "../dist/index.js";
import { FoxLoginAdmin, verifyToken } from "../dist/server.js";

// A document as the server builds it today (`docs/discovery.md`), from `api/openapi.yaml`.
const TODAY = JSON.parse(readFileSync(new URL("./fixtures/foxlogin-configuration.json", import.meta.url), "utf8"));
const WELL_KNOWN = "/.well-known/foxlogin-configuration";
const clone = (v) => JSON.parse(JSON.stringify(v));
const realNow = Date.now;
afterEach(() => {
  Date.now = realNow;
  delete globalThis.document;
});
/** Sets the clock to `ms` after the test started (each test that moves time calls `clock()` first). */
let later = () => assert.fail("call clock() first");
const clock = () => {
  const t0 = realNow();
  later = (ms) => {
    Date.now = () => t0 + ms;
  };
};

/**
 * A fake Fox Login: serves `state.doc` (or `state.docStatus`) at the well-known path of every
 * host, with an ETag and `If-None-Match` → 304, and answers API calls from `routes`
 * ("METHOD host/path" or "METHOD /path").
 */
function fakeFox(state, routes = {}) {
  const calls = [];
  const fn = async (url, init = {}) => {
    const u = new URL(url);
    const headers = Object.fromEntries(Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
    calls.push({ url, host: u.host, path: u.pathname, search: u.search, method: init.method ?? "GET", headers, cache: init.cache, body: init.body ? JSON.parse(init.body) : undefined });
    if (u.pathname === WELL_KNOWN) {
      if (state.docStatus) return new Response(JSON.stringify({ error: { code: "discovery_unavailable", message: "x" } }), { status: state.docStatus });
      const etag = `"${state.etag ?? "v1"}"`;
      const cc = state.cacheControl ?? "public, max-age=300";
      if (headers["if-none-match"] === etag) return new Response(null, { status: 304, headers: { etag, "cache-control": cc } });
      return new Response(JSON.stringify(state.doc), { status: 200, headers: { etag, "cache-control": cc, "content-type": "application/json" } });
    }
    const method = init.method ?? "GET";
    const r = routes[`${method} ${u.host}${u.pathname}`] ?? routes[`${method} ${u.pathname}`];
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: `${method} ${u.host}${u.pathname}` } }), { status: 404 });
    const { status = 200, body } = typeof r === "function" ? await r(calls.at(-1)) : r;
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  };
  fn.calls = calls;
  fn.api = () => calls.filter((c) => c.path !== WELL_KNOWN);
  fn.docs = () => calls.filter((c) => c.path === WELL_KNOWN);
  return fn;
}

const usUser = { id: "usr_us_1", region: "US", email: "sam@example.com", email_verified: true, name: "Sam", country: "US", status: "active", labels: {}, created_at: "2026-12-11T00:00:00Z", last_sign_in_at: null };
const session = (user) => ({ user, session_id: "ses_1", access_token: "at1", refresh_token: "rt1", token_type: "Bearer", expires_in: 600 });
function storageWith(entries = {}) {
  const m = new Map(Object.entries(entries));
  return { m, get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), remove: (k) => void m.delete(k) };
}

/** Today's document plus a region `US` that no SDK release knows, on a host of its own. */
function withUsRegion() {
  const d = clone(TODAY);
  d.regions.US = { host: "https://us-east.auth.foxlogin.app", jwks_uri: "https://us-east.auth.foxlogin.app/.well-known/jwks.json", status: "active" };
  d.jwks_uris.push(d.regions.US.jwks_uri);
  return d;
}

test("a region that is only in the document is used: a US account's calls go to the host the document names", async () => {
  const f = fakeFox({ doc: withUsRegion() }, {
    "POST eu.auth.foxlogin.app/v1/client/locate": { body: { region: "US", host: "https://us-east.auth.foxlogin.app" } },
    "POST us-east.auth.foxlogin.app/v1/client/sign_in": { body: session(usUser) },
    "GET us-east.auth.foxlogin.app/v1/client/profile": { body: usUser },
    "POST us-east.auth.foxlogin.app/v1/client/token": { body: { ...session(usUser), user: undefined, access_token: "at2" } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signIn({ email: "sam@example.com", password: "pw" });
  assert.equal(await fox.accountHost(), "https://us-east.auth.foxlogin.app");
  await fox.getProfile();
  assert.equal(await fox.refresh(), "at2");
  assert.deepEqual(f.api().map((c) => `${c.host}${c.path}`), [
    "eu.auth.foxlogin.app/v1/client/locate",
    "us-east.auth.foxlogin.app/v1/client/sign_in",
    "us-east.auth.foxlogin.app/v1/client/profile",
    "us-east.auth.foxlogin.app/v1/client/token",
  ]);
  // Read once, from the publishable key's region; every later call used the copy.
  assert.deepEqual(f.docs().map((c) => c.host), ["eu.auth.foxlogin.app"]);
});

test("a publishable key of a region the package never heard of reaches the host the document names", async () => {
  const d = withUsRegion();
  const f = fakeFox({ doc: d }, { "GET us-east.auth.foxlogin.app/v1/client/app": { body: { id: "app_1" } } });
  const fox = new FoxLogin({ publishableKey: "pk_live_us_x", fetch: f, discoveryUrl: "https://api.foxlogin.app" });
  assert.equal((await fox.getAppConfig()).id, "app_1");
  assert.deepEqual(f.docs().map((c) => c.host), ["api.foxlogin.app"]);
});

test("a path moved in the document is used, by the typed methods and the URL builders", async () => {
  const d = clone(TODAY);
  d.operations["client.sign_in"] = { method: "POST", path: "/v2/client/sign_in", server: "region" };
  d.operations["hosted.sign_in"] = { method: "GET", path: "/pages/sign-in", server: "hosted" };
  d.regions.EU.host = "https://eu2.auth.foxlogin.app";
  const eu = { ...usUser, id: "usr_eu_1", region: "EU" };
  const f = fakeFox({ doc: d }, {
    "POST /v1/client/locate": { body: { region: "EU", host: "https://eu2.auth.foxlogin.app" } },
    "POST eu2.auth.foxlogin.app/v2/client/sign_in": { body: session(eu) },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signIn({ email: "a@example.com", password: "pw" });
  assert.equal(fox.user.id, "usr_eu_1");
  const url = new URL(fox.hostedSignInUrl({ redirectUri: "https://app.example/cb", state: "s", codeChallenge: "c" }));
  assert.equal(`${url.host}${url.pathname}`, "eu2.auth.foxlogin.app/pages/sign-in");
});

test("request() reaches end-user and management operations this package has no method for", async () => {
  const d = clone(TODAY);
  d.operations["client.widgets.get"] = { method: "GET", path: "/v1/client/widgets/{widget_id}", server: "region" };
  d.operations["users.notes.add"] = { method: "POST", path: "/v1/applications/{app_id}/users/{user_id}/notes", server: "management" };
  const eu = { ...usUser, id: "usr_eu_1", region: "EU" };
  const f = fakeFox({ doc: d }, {
    "POST /v1/client/locate": { body: { region: "EU", host: "https://eu.auth.foxlogin.app" } },
    "POST /v1/client/sign_in": { body: session(eu) },
    "GET eu.auth.foxlogin.app/v1/client/widgets/w%201": (c) => ({ body: { id: "w 1", auth: c.headers.authorization, q: c.search } }),
    "POST api.foxlogin.app/v1/applications/app_1/users/usr_eu_1/notes": (c) => ({ status: 201, body: { text: c.body.text, auth: c.headers.authorization } }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signIn({ email: "a@example.com", password: "pw" });
  const w = await fox.request("client.widgets.get", { params: { widget_id: "w 1" }, query: { expand: "all" } });
  assert.deepEqual(w, { id: "w 1", auth: "Bearer at1", q: "?expand=all" });

  const admin = new FoxLoginAdmin({ secretKey: "sk_live_eu_x", fetch: f });
  assert.deepEqual(await admin.request("users.notes.add", { params: { app_id: "app_1", user_id: "usr_eu_1" }, body: { text: "hi" } }), { text: "hi", auth: "Bearer sk_live_eu_x" });
  // The document is public: the secret key is never sent to read it.
  assert.ok(f.docs().every((c) => !c.headers.authorization));

  await assert.rejects(fox.request("users.notes.add", { params: { app_id: "a", user_id: "u" } }), (e) => e instanceof FoxLoginError && e.code === "wrong_server");
  await assert.rejects(admin.request("users.notes.add", { params: { app_id: "a" } }), (e) => e instanceof FoxLoginError && e.code === "missing_parameter");
  await assert.rejects(admin.request("nothing.here"), (e) => e instanceof FoxLoginError && e.code === "unknown_operation");
  assert.equal(await fox.operationUrl("oauth.start", { params: { provider: "github" } }), "https://eu.auth.foxlogin.app/v1/oauth/github/start");
});

test("typed management methods take host and path from the document", async () => {
  const d = clone(TODAY);
  d.management_api = "https://mgmt.foxlogin.app";
  d.operations["users.get"] = { method: "GET", path: "/v2/apps/{app_id}/people/{user_id}", server: "management" };
  const f = fakeFox({ doc: d }, { "GET mgmt.foxlogin.app/v2/apps/app_1/people/usr%2F1": { body: { id: "usr/1" } } });
  const admin = new FoxLoginAdmin({ secretKey: "sk_live_eu_x", fetch: f });
  assert.equal((await admin.users.get("app_1", "usr/1")).id, "usr/1");
  assert.deepEqual(f.docs().map((c) => c.host), ["api.foxlogin.app"]);
});

test("discovery down and no copy: the built-in hosts and paths; the caller's call does not fail", async () => {
  const f = fakeFox({ docStatus: 503 }, { "POST eu.auth.foxlogin.app/v1/client/sign_in": { body: session({ ...usUser, id: "usr_eu_1", region: "EU" }) }, "POST /v1/client/locate": { status: 404, body: {} } });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signIn({ email: "a@example.com", password: "pw" });
  assert.equal(fox.state.status, "signed_in");
  assert.equal((await fox.getDiscovery()).management_api, "https://api.foxlogin.app");
  // A failed read is not repeated for every call.
  assert.equal(f.docs().length, 1);

  // A network error (not an HTTP answer) is the same.
  const down = async (url, init) => {
    if (new URL(url).pathname === WELL_KNOWN) throw new TypeError("fetch failed");
    return f(url, init);
  };
  const admin = new FoxLoginAdmin({ secretKey: "sk_live_eu_x", fetch: down });
  await assert.rejects(admin.users.get("app_1", "u1"), (e) => e.code === "not_found" && e.status === 404);
  assert.equal(f.calls.at(-1).url, "https://api.foxlogin.app/v1/applications/app_1/users/u1");
});

test("discovery down after a good read: the last good copy keeps being used, also by a new instance from storage", async () => {
  clock();
  const state = { doc: withUsRegion() };
  const routes = { "GET us-east.auth.foxlogin.app/v1/client/profile": { body: usUser } };
  const f = fakeFox(state, routes);
  const storage = storageWith({ "foxlogin:pk_live_eu_x": JSON.stringify({ user: usUser, refresh_token: "rt", access_token: "at", expires_at: Date.now() + 3_600_000 }) });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, storage });
  await fox.getProfile();
  state.docStatus = 503;
  later(301_000); // the copy is older than max-age: refreshed, the refresh fails
  await fox.getProfile();
  await fox.getProfile();
  assert.deepEqual(f.api().map((c) => c.host), Array(3).fill("us-east.auth.foxlogin.app"));
  assert.equal(f.docs().length, 2);

  // A new page load, Fox Login still down: the copy in storage.
  const g = fakeFox({ docStatus: 503 }, routes);
  const again = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: g, storage });
  await again.getProfile();
  assert.deepEqual(g.api().map((c) => c.host), ["us-east.auth.foxlogin.app"]);
});

test("a document naming a host outside foxlogin.app is refused; the last good copy (or the built-ins) stays", async () => {
  clock();
  for (const evil of ["https://eu.auth.foxlogin.app.evil.example", "https://evil.example", "http://eu.auth.foxlogin.app", "https://user@eu.auth.foxlogin.app"]) {
    for (const where of ["region", "management", "jwks"]) {
      const d = clone(TODAY);
      if (where === "region") d.regions.EU.host = evil;
      if (where === "management") d.management_api = evil;
      if (where === "jwks") d.jwks_uris = [`${evil}/.well-known/jwks.json`];
      const f = fakeFox({ doc: d });
      const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
      const used = await fox.getDiscovery();
      assert.equal(used.regions.EU, undefined, `${where} ${evil}: the built-ins are used`);
      assert.equal(used.management_api, "https://api.foxlogin.app");
    }
  }
  // After a good copy, a tampered one is not taken.
  const state = { doc: withUsRegion() };
  const admin = new FoxLoginAdmin({ secretKey: "sk_live_eu_x", fetch: fakeFox(state), discoveryUrl: "https://api.foxlogin.app/" });
  assert.equal((await admin.getDiscovery()).regions.US.host, "https://us-east.auth.foxlogin.app");
  state.doc = clone(state.doc);
  state.doc.regions.US.host = "https://collector.example";
  state.etag = "v2";
  later(301_000);
  await admin.getDiscovery();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal((await admin.getDiscovery()).regions.US.host, "https://us-east.auth.foxlogin.app");
});

test("other hosts only when the developer allows them; http only for localhost", async () => {
  const local = clone(TODAY);
  local.management_api = "http://localhost:8080";
  local.regions.EU.host = "http://localhost:8081";
  local.regions.EU.jwks_uri = "http://localhost:8081/.well-known/jwks.json";
  local.jwks_uris = [local.regions.EU.jwks_uri];
  // Not allowed: refused.
  assert.equal((await new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: fakeFox({ doc: local }) }).getDiscovery()).regions.EU, undefined);
  // A custom baseUrl trusts its own host (all ports of it).
  const f = fakeFox({ doc: local }, { "GET localhost:8081/v1/client/ip": { body: { country: "DE", sign_up_allowed: true, sign_in_allowed: true, ip_check: false } } });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", baseUrl: "http://localhost:8081", fetch: f });
  assert.equal((await fox.getDiscovery()).regions.EU.host, "http://localhost:8081");
  await fox.checkIp();
  assert.equal(f.docs()[0].url, "http://localhost:8081/.well-known/foxlogin-configuration");
  // allowedHosts: https anywhere listed; http still only on localhost.
  const staging = clone(TODAY);
  staging.regions.EU.host = "https://eu.auth.staging.example";
  assert.equal((await new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: fakeFox({ doc: staging }), allowedHosts: ["eu.auth.staging.example"] }).getDiscovery()).regions.EU.host, "https://eu.auth.staging.example");
  staging.regions.EU.host = "http://eu.auth.staging.example";
  assert.equal((await new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: fakeFox({ doc: staging }), allowedHosts: ["eu.auth.staging.example"] }).getDiscovery()).regions.EU, undefined);
});

test("server side: ETag revalidation after max-age (304 keeps the copy), none before", async () => {
  clock();
  const state = { doc: withUsRegion(), cacheControl: "public, max-age=60" };
  const f = fakeFox(state, { "GET api.foxlogin.app/v1/applications": { body: { data: [] } } });
  const admin = new FoxLoginAdmin({ secretKey: "sk_live_eu_x", fetch: f, discoveryUrl: "https://api.foxlogin.app/.well-known/foxlogin-configuration" });
  await admin.applications.list();
  later(59_000);
  await admin.applications.list();
  assert.equal(f.docs().length, 1, "fresh for max-age=60");
  later(61_000);
  await admin.applications.list();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(f.docs().length, 2);
  assert.equal(f.docs()[0].headers["if-none-match"], undefined);
  assert.equal(f.docs()[1].headers["if-none-match"], '"v1"');
  // 304: the copy stays and is fresh again.
  assert.equal((await admin.getDiscovery()).regions.US.host, "https://us-east.auth.foxlogin.app");
  later(61_000 + 30_000);
  await admin.applications.list();
  assert.equal(f.docs().length, 2);
  // A changed document (new ETag) replaces the copy on the next revalidation.
  state.etag = "v2";
  state.doc = clone(TODAY);
  later(61_000 + 61_000 + 1_000);
  await admin.getDiscovery();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal((await admin.getDiscovery()).regions.US, undefined);
});

test("browser: no If-None-Match (it would need a preflight); the browser cache revalidates", async () => {
  clock();
  globalThis.document = {};
  const f = fakeFox({ doc: TODAY });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.getDiscovery();
  later(301_000);
  await fox.getDiscovery();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(f.docs().length, 2);
  for (const c of f.docs()) {
    assert.equal(c.headers["if-none-match"], undefined);
    assert.equal(c.cache, "no-cache");
  }
});

test("verifyToken: the key sets and issuer come from the document; a new region's keys verify without an update", async () => {
  clock();
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
  const jwk = { ...(await exportJWK(publicKey)), kid: "us-v1", alg: "EdDSA", use: "sig" };
  const d = withUsRegion();
  d.issuer = "https://id.foxlogin.app";
  const state = { doc: TODAY };
  const f = fakeFox(state, {
    "GET eu.auth.foxlogin.app/.well-known/jwks.json": { body: { keys: [] } },
    "GET tr.auth.foxlogin.app/.well-known/jwks.json": { body: { keys: [] } },
    "GET us-east.auth.foxlogin.app/.well-known/jwks.json": { body: { keys: [jwk] } },
  });
  const now = Math.floor(Date.now() / 1000);
  const token = await new SignJWT({ sub: "usr_us_1", rgn: "US", app: "app_1" }).setProtectedHeader({ alg: "EdDSA", kid: "us-v1", typ: "JWT" }).setIssuer("https://id.foxlogin.app").setIssuedAt(now).setExpirationTime(now + 600).sign(privateKey);
  // Today's document has no US region: the key is unknown.
  await assert.rejects(verifyToken(token, { fetch: f, multiApp: true }), (e) => e.code === "invalid_token");
  // The region is added: the unknown kid refreshes the document, then its key sets.
  state.doc = d;
  state.etag = "v2";
  later(31_000);
  const claims = await verifyToken(token, { fetch: f, multiApp: true });
  assert.equal(claims.sub, "usr_us_1");
  assert.ok(f.calls.some((c) => c.host === "us-east.auth.foxlogin.app"));
  // The issuer is the document's: the default one is now refused, an explicit option wins.
  const other = await new SignJWT({ sub: "u" }).setProtectedHeader({ alg: "EdDSA", kid: "us-v1" }).setIssuer("https://api.foxlogin.app").setIssuedAt(now).setExpirationTime(now + 600).sign(privateKey);
  await assert.rejects(verifyToken(other, { fetch: f, multiApp: true }), (e) => e.code === "invalid_token");
  assert.equal((await verifyToken(other, { fetch: f, issuer: "https://api.foxlogin.app", multiApp: true })).sub, "u");
  // An unknown kid within 30 s of the last read does not read the document again.
  const reads = f.docs().length;
  const stray = await new SignJWT({ sub: "u" }).setProtectedHeader({ alg: "EdDSA", kid: "nobody" }).setIssuer("https://id.foxlogin.app").setIssuedAt(now).setExpirationTime(now + 600).sign(privateKey);
  await assert.rejects(verifyToken(stray, { fetch: f, multiApp: true }), (e) => e.code === "invalid_token");
  assert.equal(f.docs().length, reads);
});
