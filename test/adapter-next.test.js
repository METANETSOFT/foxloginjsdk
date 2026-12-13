import { test } from "node:test";
import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { tokens } from "./adapter-helpers.js";

// next/headers and next/navigation are not installed: point them at small stand-ins.
const stub = new URL("./fixtures/next-stub/", import.meta.url);
registerHooks({
  resolve(spec, ctx, next) {
    if (spec === "next/headers") return { url: new URL("headers.js", stub).href, shortCircuit: true };
    if (spec === "next/navigation") return { url: new URL("navigation.js", stub).href, shortCircuit: true };
    return next(spec, ctx);
  },
});
const { auth, requireAuth, getSession, getRequestToken, withSession, foxLoginProxy, sessionRoute, sessionCookie } = await import("../dist/next.js");

const { jwks, sign } = await tokens();
const opts = { jwks, multiApp: true };
const req = (path, { method = "GET", headers = {} } = {}) => new Request(`https://app.example${path}`, { method, headers: { host: "app.example", ...headers } });

test("next: getSession reads the Bearer header, then the cookie", async () => {
  const t = await sign();
  assert.equal((await getSession(req("/x", { headers: { authorization: `Bearer ${t}` } }), opts)).sub, "usr_eu_1");
  assert.equal((await getSession(req("/x", { headers: { cookie: `a=1; foxlogin_token=${t}` } }), opts)).sub, "usr_eu_1");
  assert.equal(getRequestToken(req("/x", { headers: { cookie: `foxlogin_token=${t}` } })), t);
  assert.equal(await getSession(req("/x", { headers: { cookie: `foxlogin_token=${t}` } }), { ...opts, cookieName: false }), null);
  assert.equal(await getSession(req("/x", { headers: { authorization: "Bearer nope" } }), opts), null);
  assert.equal(await getSession(req("/x"), opts), null);
  assert.equal(await getSession(req("/x", { headers: { authorization: `Bearer ${t}` } }), { ...opts, applicationId: "app_2" }), null);
});

test("next: a cookie-authenticated POST from another site is refused", async () => {
  const t = await sign();
  const cookie = `foxlogin_token=${t}`;
  assert.equal(await getSession(req("/x", { method: "POST", headers: { cookie, origin: "https://evil.example" } }), opts), null);
  assert.equal(await getSession(req("/x", { method: "POST", headers: { cookie, "sec-fetch-site": "cross-site" } }), opts), null);
  assert.ok(await getSession(req("/x", { method: "POST", headers: { cookie, origin: "https://app.example" } }), opts));
  assert.ok(await getSession(req("/x", { method: "POST", headers: { cookie, origin: "https://app.example", host: "internal:3000", "x-forwarded-host": "app.example" } }), opts));
  assert.ok(await getSession(req("/x", { method: "POST", headers: { cookie, origin: "https://evil.example" } }), { ...opts, checkOrigin: false }));
  // A Bearer header cannot be sent by another site's form.
  assert.ok(await getSession(req("/x", { method: "POST", headers: { authorization: `Bearer ${t}`, origin: "https://evil.example" } }), opts));
});

test("next: withSession answers 401 JSON or calls the handler with the claims", async () => {
  const GET = withSession(async (_req, { session, params }) => Response.json({ sub: session.sub, params }), opts);
  const no = await GET(req("/api/me"), { params: { id: "1" } });
  assert.equal(no.status, 401);
  assert.deepEqual(await no.json(), { error: { code: "signed_out", message: "Sign in first." } });
  const yes = await GET(req("/api/me", { headers: { authorization: `Bearer ${await sign()}` } }), { params: { id: "1" } });
  assert.deepEqual(await yes.json(), { sub: "usr_eu_1", params: { id: "1" } });
});

test("next: foxLoginProxy redirects pages, answers 401 for APIs, lets others through", async () => {
  const proxy = foxLoginProxy({ ...opts, protect: ["/dashboard", "/api/private/"], signInUrl: "/sign-in" });
  assert.equal(await proxy(req("/")), undefined);
  assert.equal(await proxy(req("/dashboardx")), undefined);
  const r = await proxy(req("/dashboard/a?b=1"));
  assert.equal(r.status, 307);
  assert.equal(r.headers.get("location"), "https://app.example/sign-in?redirect_url=%2Fdashboard%2Fa%3Fb%3D1");
  assert.equal((await proxy(req("/api/private/x"))).status, 401);
  assert.equal(await proxy(req("/dashboard", { headers: { cookie: `foxlogin_token=${await sign()}` } })), undefined);
  const all = foxLoginProxy({ ...opts, protect: (p) => p.startsWith("/admin") });
  assert.equal((await all(req("/admin"))).status, 401);
  assert.equal(await all(req("/home")), undefined);
  assert.throws(() => foxLoginProxy({ signInUrl: "https://evil.example/" }), /path/);
});

test("next: sessionRoute sets an httpOnly cookie from the Bearer token and clears it", async () => {
  const { POST, DELETE } = sessionRoute({ ...opts, applicationId: "app_1" });
  const t = await sign();
  const ok = await POST(req("/api/foxlogin/session", { method: "POST", headers: { authorization: `Bearer ${t}` } }));
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { signedIn: true, changed: true });
  const c = ok.headers.get("set-cookie");
  assert.match(c, new RegExp(`^foxlogin_token=${t.replace(/\./g, "\\.")}; Path=/; Max-Age=(59\\d|600); HttpOnly; SameSite=Lax; Secure$`));
  // Same session again (a refreshed token): not a change.
  const again = await POST(req("/api/foxlogin/session", { method: "POST", headers: { authorization: `Bearer ${await sign()}`, cookie: `foxlogin_token=${t}` } }));
  assert.deepEqual(await again.json(), { signedIn: true, changed: false });
  // Only the header counts, never a cookie or body.
  const bad = await POST(req("/api/foxlogin/session", { method: "POST", headers: { cookie: `foxlogin_token=${t}` } }));
  assert.equal(bad.status, 401);
  assert.match(bad.headers.get("set-cookie"), /Max-Age=0/);
  const other = await POST(req("/api/foxlogin/session", { method: "POST", headers: { authorization: `Bearer ${await sign({ app: "app_2" })}` } }));
  assert.equal(other.status, 401);
  const del = await DELETE(req("/api/foxlogin/session", { method: "DELETE", headers: { cookie: `foxlogin_token=${t}` } }));
  assert.deepEqual(await del.json(), { signedIn: false, changed: true });
  assert.match(del.headers.get("set-cookie"), /^foxlogin_token=; Path=\/; Max-Age=0; HttpOnly; SameSite=Lax; Secure$/);
});

test("next: sessionCookie options", () => {
  assert.equal(sessionCookie("t", 10.7, { secure: false, sameSite: "strict", cookieName: "s", domain: "example.com" }), "s=t; Path=/; Max-Age=10; HttpOnly; SameSite=Strict; Domain=example.com");
});

test("next: auth() and requireAuth() read next/headers", async () => {
  const t = await sign();
  globalThis.__nextRequest = { headers: {}, cookies: { foxlogin_token: t } };
  assert.equal((await auth(opts)).sub, "usr_eu_1");
  globalThis.__nextRequest = { headers: { authorization: `Bearer ${await sign({ sub: "usr_eu_2" })}` }, cookies: { foxlogin_token: t } };
  assert.equal((await auth(opts)).sub, "usr_eu_2");
  globalThis.__nextRequest = { headers: {}, cookies: {} };
  assert.equal(await auth(opts), null);
  await assert.rejects(requireAuth(opts), { code: "signed_out", status: 401 });
  await assert.rejects(requireAuth({ ...opts, redirectTo: "/sign-in" }), (e) => e.digest.includes("/sign-in"));
  globalThis.__nextRequest = { headers: {}, cookies: { foxlogin_token: t } };
  assert.equal((await requireAuth(opts)).sub, "usr_eu_1");
});
