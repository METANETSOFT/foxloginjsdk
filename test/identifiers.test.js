import { test } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { FoxLogin, ErrorCodes, refusalOf, identifierKind } from "../dist/index.js";
import { FoxLoginAdmin, verifyToken } from "../dist/server.js";
import { startIdentifierChange, submitFactor, confirmIdentifierChange, cancelIdentifierChange, listIdentifiers } from "../dist/identifiers.js";
import * as ex from "../dist/express.js";
import { tokens } from "./adapter-helpers.js";

// Flexible sign-in identifiers: email may be absent, phone / username / guest sign-ups, the
// requirements outcome, identifier changes, error codes, the server side. HTTP is mocked.

const hosts = { EU: "https://eu.auth.foxlogin.app", TR: "https://tr.auth.foxlogin.app" };
const phoneUser = {
  id: "usr_tr_1", region: "TR", email: null, email_verified: false, phone: "+905321234567", phone_verified: true, username: null,
  identifiers: [{ id: "idn_1", kind: "phone", value: "+905321234567", verified: true, verified_at: "2026-12-13T00:00:00Z", primary: true, source: "user", state: "active", created_at: "2026-12-13T00:00:00Z" }],
  name: null, country: "TR", status: "active", labels: {}, created_at: "2026-12-13T00:00:00Z", last_sign_in_at: null,
};
const pair = { session_id: "ses_1", access_token: "at_full", refresh_token: "rt1", token_type: "Bearer", expires_in: 600 };
const session = (user = phoneUser) => ({ user, ...pair });
const restricted = (user = phoneUser, requirements = ["data_required", "verification_required"]) => ({
  user, session_id: "ses_r", access_token: "at_req", refresh_token: "rt_req", token_type: "Bearer", expires_in: 600,
  status: "requirements", requirements, details: { fields: ["name"], identifiers: ["email"], verify: [] }, requirements_token: "at_req",
});
const err = (status, code, details) => ({ status, body: { error: { code, message: code, ...(details ? { details } : {}) } } });

function mockFetch(routes) {
  const calls = [];
  const fn = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 });
    const method = init.method ?? "GET";
    calls.push({ url, host: u.host, path: u.pathname, search: u.searchParams, method, headers: init.headers ?? {}, body: init.body ? JSON.parse(init.body) : undefined });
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

const appConfig = (identifiers) => ({ id: "app_1", name: "Anka", region: "EU", sign_in: { password: true, email_code: false }, providers: { google: { enabled: false } }, user_fields: { fields: { email: { mode: "optional", editable: true } }, custom: [{ key: "plan", label: "Plan", type: "text", mode: "off", editable: true, off_since: "2026-11-01T00:00:00Z" }] }, country_restriction: { mode: "all", countries: [] }, regions: { hosts, countries: { TR: "TR" }, default: "EU" }, ...(identifiers ? { identifiers } : {}) });

test("identifierKind reads the sign-in box like the server", () => {
  assert.deepEqual(identifierKind(" a@b.com "), { kind: "email", value: "a@b.com" });
  assert.deepEqual(identifierKind("+90 (532) 123-45-67"), { kind: "phone", value: "+905321234567" });
  assert.deepEqual(identifierKind("0532 123 45 67", "90"), { kind: "phone", value: "+905321234567" });
  assert.deepEqual(identifierKind("0090532123", "90"), { kind: "phone", value: "+90532123" });
  assert.deepEqual(identifierKind("0532 123 45 67"), { kind: "username", value: "0532 123 45 67" });
  assert.deepEqual(identifierKind("123456"), { kind: "username", value: "123456" });
  assert.deepEqual(identifierKind("ece"), { kind: "username", value: "ece" });
});

test("a user without an email parses: email null, phone, identifiers", async () => {
  const f = mockFetch({ "/v1/client/app": { body: appConfig({ email: "optional", phone: "optional", username: "optional", guest: false, default_calling_code: "90" }) }, "/v1/client/locate": { body: { region: "TR", host: hosts.TR } }, "/v1/client/sign_in": { body: session() } });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  const r = await fox.signIn({ identifier: "0532 123 45 67", password: "pw" });
  assert.equal(r.status, "signed_in");
  assert.equal(r.user.email, null);
  assert.equal(r.user.phone, "+905321234567");
  assert.equal(r.user.identifiers[0].kind, "phone");
  // The national number was located as a phone with the application's calling code.
  assert.deepEqual(f.last("/v1/client/locate").body, { phone: "+905321234567" });
  assert.deepEqual(f.last("/v1/client/sign_in").body, { identifier: "0532 123 45 67", password: "pw" });
  assert.equal(f.last("/v1/client/sign_in").host, "tr.auth.foxlogin.app");
  assert.equal((await fox.getAppConfig()).user_fields.custom[0].off_since, "2026-11-01T00:00:00Z");
});

test("signUp with a phone: 202 verification_sent with the channel; verifySignUp goes to the same host", async () => {
  const f = mockFetch({
    "/v1/client/app": { body: appConfig() },
    "/v1/client/sign_up": { status: 202, body: { status: "verification_sent", channel: "phone" } },
    "/v1/client/sign_up/verify": { body: session() },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  const r = await fox.signUp({ phone: "+90 532 123 45 67", password: "pw", country: "TR" });
  assert.deepEqual(r, { status: "verification_sent", channel: "phone" });
  const sent = f.last("/v1/client/sign_up");
  assert.equal(sent.host, "tr.auth.foxlogin.app");
  assert.deepEqual(sent.body, { phone: "+905321234567", password: "pw", country: "TR" });
  assert.equal("labels" in sent.body, false);
  const s = await fox.verifySignUp({ phone: "+905321234567", code: "123456" });
  assert.equal(s.status, "signed_in");
  assert.equal(f.last("/v1/client/sign_up/verify").host, "tr.auth.foxlogin.app");
  assert.equal(f.all("/v1/client/locate").length, 0, "the sign-up host is remembered");
});

test("signUp with a username only signs in at once; nothing at all is missing_identifier; labels_not_allowed passes through", async () => {
  const f = mockFetch({
    "/v1/client/app": { body: appConfig() },
    "/v1/client/sign_up": (c) => (c.body.labels ? err(400, "labels_not_allowed") : { body: session({ ...phoneUser, phone: null, username: "ece" }) }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  const r = await fox.signUp({ username: "ece", password: "pw", country: "TR" });
  assert.equal(r.status, "signed_in");
  assert.equal(fox.user.username, "ece");
  await assert.rejects(fox.signUp({ country: "TR", password: "pw" }), (e) => e.code === ErrorCodes.missingIdentifier);
  await assert.rejects(fox.signUp({ phone: "0532", country: "TR" }), (e) => e.code === ErrorCodes.invalidPhone);
  await assert.rejects(fox.signUp({ username: "ece", country: "TR", labels: { plan: "pro" } }), (e) => e.status === 400 && e.code === ErrorCodes.labelsNotAllowed);
});

test("signUpAsGuest posts the country; guest_disabled passes through", async () => {
  let open = true;
  const f = mockFetch({
    "/v1/client/app": { body: appConfig() },
    "/v1/client/sign_up/guest": () => (open ? { body: session({ ...phoneUser, phone: null, username: "guest-k3x9q", identifiers: [] }) } : err(403, "guest_disabled")),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  const r = await fox.signUpAsGuest({ country: "TR" });
  assert.equal(r.status, "signed_in");
  assert.deepEqual(f.last("/v1/client/sign_up/guest").body, { country: "TR" });
  assert.equal(f.last("/v1/client/sign_up/guest").host, "tr.auth.foxlogin.app");
  open = false;
  await assert.rejects(fox.signUpAsGuest({ country: "TR" }), (e) => e.status === 403 && e.code === ErrorCodes.guestDisabled);
});

test("status requirements: never stored as a session; profile and completeRequirements use the requirements token", async () => {
  let owed = true;
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in": { body: restricted() },
    "GET /v1/client/profile": { body: phoneUser },
    "PATCH /v1/client/profile": (c) => ({ body: { ...phoneUser, name: c.body.name } }),
    "/v1/client/requirements/complete": () => (owed ? err(403, "requirements_pending", { requirements: ["verification_required"], details: { fields: [], identifiers: [], verify: [{ id: "idn_2", kind: "email", value: "a@b.com" }] } }) : { body: session({ ...phoneUser, name: "Ece" }) }),
  });
  const store = new Map();
  const storage = { get: (k) => store.get(k) ?? null, set: (k, v) => void store.set(k, v), remove: (k) => void store.delete(k) };
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts, storage });
  const r = await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.equal(r.status, "requirements");
  assert.deepEqual(r.requirements, ["data_required", "verification_required"]);
  assert.deepEqual(r.details.fields, ["name"]);
  assert.equal(r.requirementsToken, "at_req");
  assert.equal(r.expiresIn, 600);
  assert.equal(fox.user, null);
  assert.equal(await fox.getToken(), null);
  assert.equal(store.size, 0, "nothing stored");
  assert.equal(fox.requirements.requirementsToken, "at_req");

  await fox.getProfile();
  assert.equal(f.last("/v1/client/profile").headers.authorization, "Bearer at_req");
  assert.equal(f.last("/v1/client/profile").host, "tr.auth.foxlogin.app");
  await fox.updateProfile({ name: "Ece" });
  assert.equal(f.last("/v1/client/profile").method, "PATCH");

  const again = await fox.completeRequirements();
  assert.equal(again.status, "requirements");
  assert.deepEqual(again.requirements, ["verification_required"]);
  assert.equal(again.details.verify[0].value, "a@b.com");
  assert.equal(f.last("/v1/client/requirements/complete").headers.authorization, "Bearer at_req");

  owed = false;
  const done = await fox.completeRequirements();
  assert.equal(done.status, "signed_in");
  assert.equal(fox.user.name, "Ece");
  assert.equal(await fox.getToken(), "at_full");
  assert.equal(fox.requirements, null);
  await assert.rejects(fox.completeRequirements(), (e) => e.code === "no_requirements");
});

test("completeRequirements renews an expired requirements token with the refresh token", async () => {
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in": { body: restricted() },
    "/v1/client/token": { body: { ...restricted(), access_token: "at_req2", requirements_token: "at_req2", refresh_token: "rt_req2" } },
    "/v1/client/requirements/complete": (c) => (c.headers.authorization === "Bearer at_req" ? err(401, "invalid_token") : { body: session() }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signIn({ email: "a@b.com", password: "pw" });
  const r = await fox.completeRequirements();
  assert.equal(r.status, "signed_in");
  assert.deepEqual(f.last("/v1/client/token").body, { refresh_token: "rt_req" });
  assert.equal(f.last("/v1/client/requirements/complete").headers.authorization, "Bearer at_req2");
});

test("a second step that answers with a restricted pair is not stored: requirements_pending, requirements kept", async () => {
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in": { body: { status: "mfa_required", mfa_token: "mfa_1", factors: ["totp"] } },
    "/v1/client/sign_in/mfa": { body: restricted(phoneUser, ["data_required"]) },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  const r = await fox.signIn({ email: "a@b.com", password: "pw" });
  assert.equal(r.status, "mfa_required");
  await assert.rejects(fox.verifyMfa({ mfaToken: r.mfaToken, code: "123456" }), (e) => e.status === 403 && e.code === "requirements_pending" && refusalOf(e).requirements[0] === "data_required");
  assert.equal(fox.user, null);
  assert.deepEqual(fox.requirements.requirements, ["data_required"]);
});

test("codes by identifier, password reset by identifier, locate by identifier", async () => {
  const f = mockFetch({
    "/v1/client/app": { body: appConfig({ email: "optional", phone: "optional", username: "required", guest: true, default_calling_code: null }) },
    "/v1/client/locate": (c) => ({ body: c.body.phone || c.body.identifier ? { region: "TR", host: hosts.TR } : { region: "EU", host: hosts.EU } }),
    "/v1/client/sign_in/code": { status: 202, body: { status: "code_sent" } },
    "/v1/client/sign_in/code/verify": { body: session() },
    "/v1/client/password_reset": { status: 202, body: { status: "code_sent" } },
    "/v1/client/password_reset/confirm": { body: session() },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  assert.deepEqual(await fox.sendSignInCode({ identifier: "+905321234567" }), { status: "code_sent" });
  assert.deepEqual(f.last("/v1/client/sign_in/code").body, { identifier: "+905321234567" });
  assert.equal(f.last("/v1/client/sign_in/code").host, "tr.auth.foxlogin.app");
  assert.equal((await fox.verifySignInCode({ identifier: "+905321234567", code: "123456" })).status, "signed_in");
  assert.deepEqual(f.last("/v1/client/sign_in/code/verify").body, { identifier: "+905321234567", code: "123456" });
  assert.equal((await fox.signInWithCode({ identifier: "+905321234567", code: "1" })).status, "signed_in");

  await fox.startPasswordReset({ identifier: "+905321234567" });
  assert.deepEqual(f.last("/v1/client/password_reset").body, { identifier: "+905321234567" });
  await fox.confirmPasswordReset({ identifier: "+905321234567", code: "1", password: "pw" });
  assert.deepEqual(f.last("/v1/client/password_reset/confirm").body, { identifier: "+905321234567", code: "1", password: "pw" });
  assert.equal(f.last("/v1/client/password_reset/confirm").host, "tr.auth.foxlogin.app");

  // Usernames are located when the application takes them (identifiers.username is on).
  assert.equal(await fox.hostForIdentifier("ece"), hosts.EU);
  assert.deepEqual(f.last("/v1/client/locate").body, { username: "ece" });
  assert.deepEqual(await fox.locate({ identifier: "ece" }), { region: "TR", host: hosts.TR });
});

test("identifier changes: request bodies, factor shapes, confirm updates the stored user, cancel is DELETE", async () => {
  // Since 2026-12-15: a strong factor, then the code to the new value; no code to the old value.
  const change = { id: "chg_1", action: "change", kind: "email", steps: [{ step: "factor", done: false }, { step: "new_code", done: false, sent: false }], factors: ["totp", "passkey", "recovery_code"], expires_at: "2026-12-16T01:00:00Z" };
  // A legacy change started before 2026-12-15 still carries an old_code step.
  const legacy = { id: "chg_0", action: "change", kind: "email", steps: [{ step: "old_code", done: false }, { step: "factor", done: false }, { step: "new_code", done: false }], factors: ["totp"], expires_at: "2026-12-15T01:00:00Z" };
  const after = { ...phoneUser, email: "new@b.com", email_verified: true };
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in": { body: session() },
    "GET /v1/client/identifiers": { body: { identifiers: phoneUser.identifiers, factors: { totp: true, passkey: false, recovery_codes: true }, frozen: false } },
    "POST /v1/client/identifiers/changes": { status: 201, body: { change } },
    "POST /v1/client/identifiers/changes/chg_0/old_code": { body: { change: { ...legacy, steps: [{ step: "old_code", done: true }, ...legacy.steps.slice(1)] } } },
    "POST /v1/client/identifiers/changes/chg_1/factor": { body: { change } },
    "POST /v1/client/identifiers/changes/chg_1/confirm": { body: { user: after, identifiers: [] } },
    "DELETE /v1/client/identifiers/changes/chg_1": { status: 204 },
    "POST /v1/client/identifiers/idn_1/primary": { body: { identifiers: [] } },
    "POST /v1/client/identifiers/dispute": { body: { status: "frozen", dispute_id: "dsp_1" } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signIn({ email: "a@b.com", password: "pw" });

  const list = await listIdentifiers(fox);
  assert.equal(list.factors.totp, true);
  const c = await startIdentifierChange(fox, { action: "change", kind: "email", identifierId: "idn_1", value: "new@b.com" });
  assert.equal(c.id, "chg_1");
  const sent = f.last("/v1/client/identifiers/changes");
  assert.deepEqual(sent.body, { action: "change", kind: "email", identifier_id: "idn_1", value: "new@b.com" });
  assert.equal(sent.headers.authorization, "Bearer at_full");
  assert.equal(sent.host, "tr.auth.foxlogin.app");
  assert.deepEqual(c.steps.map((s) => s.step), ["factor", "new_code"]);

  // Deprecated, kept for legacy changes that carry an old_code step.
  const legacyAfter = await fox.submitOldCode("chg_0", "111111");
  assert.deepEqual(f.last("/v1/client/identifiers/changes/chg_0/old_code").body, { code: "111111" });
  assert.equal(legacyAfter.steps[0].done, true);
  await submitFactor(fox, "chg_1", { totp: "222222" });
  assert.deepEqual(f.last("/v1/client/identifiers/changes/chg_1/factor").body, { totp: "222222" });
  await fox.submitFactor("chg_1", { recoveryCode: "abcd" });
  assert.deepEqual(f.last("/v1/client/identifiers/changes/chg_1/factor").body, { recovery_code: "abcd" });
  await fox.submitFactor("chg_1", { passkeyToken: "pkt_1", credential: { id: "c" } });
  assert.deepEqual(f.last("/v1/client/identifiers/changes/chg_1/factor").body, { passkey_token: "pkt_1", credential: { id: "c" } });

  const done = await confirmIdentifierChange(fox, "chg_1", { code: "333333" });
  assert.equal(done.user.email, "new@b.com");
  assert.equal(fox.user.email, "new@b.com");
  await cancelIdentifierChange(fox, "chg_1");
  assert.equal(f.last("/v1/client/identifiers/changes/chg_1").method, "DELETE");
  await fox.makeIdentifierPrimary("idn_1");
  assert.equal(f.last("/v1/client/identifiers/idn_1/primary").method, "POST");
  assert.equal((await fox.disputeIdentifierChange({ token: "dsp_tok" })).dispute_id, "dsp_1");
  assert.deepEqual(f.last("/v1/client/identifiers/dispute").body, { token: "dsp_tok" });
});

test("identifier change refusals: strong_factor_required, identifiers_frozen, identifier_taken", async () => {
  let answer = err(403, "strong_factor_required", { factors: ["totp", "passkey", "recovery_code"] });
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in": { body: session() },
    "POST /v1/client/identifiers/changes": () => answer,
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signIn({ email: "a@b.com", password: "pw" });
  await assert.rejects(fox.startIdentifierChange({ action: "add", kind: "email", value: "x@y.com" }), (e) => {
    const r = refusalOf(e);
    return e.code === ErrorCodes.strongFactorRequired && r.code === "strong_factor_required" && r.factors.includes("passkey");
  });
  answer = err(423, "identifiers_frozen");
  await assert.rejects(fox.startIdentifierChange({ action: "add", kind: "email", value: "x@y.com" }), (e) => e.status === 423 && refusalOf(e).code === "identifiers_frozen");
  answer = err(409, "identifier_taken");
  await assert.rejects(fox.startIdentifierChange({ action: "add", kind: "username", value: "taken" }), (e) => e.code === ErrorCodes.identifierTaken);
});

test("verifyToken refuses a requirements token (req claim) with 403 requirements_pending; full tokens pass", async () => {
  const { jwks, sign } = await tokens();
  const claims = await verifyToken(await sign({ phone_number: "+905****4567", phone_number_verified: true, preferred_username: "ece" }), { jwks, multiApp: true });
  assert.equal(claims.preferred_username, "ece");
  assert.equal(claims.email, undefined);
  assert.equal((await verifyToken(await sign({ req: [] }), { jwks, multiApp: true })).sub, "usr_eu_1");
  await assert.rejects(verifyToken(await sign({ req: ["data_required"] }), { jwks, multiApp: true }), (e) => e.status === 403 && e.code === ErrorCodes.requirementsPending && e.details.requirements[0] === "data_required");
});

test("express: a requirements token is never signed in (403 requirements_pending)", async () => {
  const { jwks, sign } = await tokens();
  const app = express();
  app.get("/me", ex.requireAuth({ jwks }), (req, res) => res.json({ sub: req.foxUser.sub }));
  app.get("/maybe", ex.optionalAuth({ jwks }), (req, res) => res.json({ user: req.foxUser?.sub ?? null }));
  const server = app.listen(0);
  await new Promise((r) => server.once("listening", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const t = await sign({ req: ["verification_required"] });
    const r = await fetch(`${base}/me`, { headers: { authorization: `Bearer ${t}` } });
    assert.equal(r.status, 403);
    assert.equal((await r.json()).error.code, "requirements_pending");
    assert.deepEqual(await (await fetch(`${base}/maybe`, { headers: { authorization: `Bearer ${t}` } })).json(), { user: null });
  } finally {
    server.close();
  }
});

test("updateProfile: an identifier change is refused with 409 identifier_change_2fa_required and its details", async () => {
  const details = { field: "phone", factors: ["totp", "recovery_code"], steps: ["factor", "new_code"] };
  const f = mockFetch({
    "/v1/client/locate": { body: { region: "TR", host: hosts.TR } },
    "/v1/client/sign_in": { body: session() },
    "PATCH /v1/client/profile": (c) => (c.body.profile?.phone ? err(409, "identifier_change_2fa_required", details) : { body: phoneUser }),
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f, regionHosts: hosts });
  await fox.signIn({ email: "a@b.com", password: "pw" });
  await assert.rejects(fox.updateProfile({ profile: { phone: "+905329999999" } }), (e) => {
    assert.equal(e.name, "FoxLoginError");
    assert.equal(e.status, 409);
    assert.equal(e.code, "identifier_change_2fa_required");
    assert.equal(e.code, ErrorCodes.identifierChange2faRequired);
    assert.deepEqual(e.details, details);
    return true;
  });
  assert.notEqual(ErrorCodes.identifierChange2faRequired, ErrorCodes.identifierChangeRequired, "the Management API code stays separate");
});

test("admin: create with a phone, setLabels, list filters, identifiers, unfreeze, links.verify", async () => {
  const f = mockFetch({
    "POST /v1/applications/app_1/users": (c) => ({ status: 201, body: { ...phoneUser, phone: c.body.phone } }),
    "PUT /v1/applications/app_1/users/usr_tr_1/labels": (c) => ({ body: c.body }),
    "GET /v1/applications/app_1/users": { body: { data: [phoneUser], next_cursor: null, partial: false, regions_unavailable: [] } },
    "PATCH /v1/applications/app_1/users/usr_tr_1": (c) => (c.body.profile?.phone ? err(409, "identifier_change_required", { field: "phone" }) : { body: phoneUser }),
    "POST /v1/applications/app_1/users/usr_tr_1/identifiers": { status: 202, body: { status: "approval_requested", request: { id: "apr_1" } } },
    "GET /v1/applications/app_1/users/usr_tr_1/identifiers": { body: { identifiers: phoneUser.identifiers } },
    "PATCH /v1/applications/app_1/users/usr_tr_1/identifiers/idn_1": { body: { identifiers: phoneUser.identifiers } },
    "DELETE /v1/applications/app_1/users/usr_tr_1/identifiers/idn_1": err(409, "last_identifier"),
    "POST /v1/applications/app_1/users/usr_tr_1/unfreeze": { body: { ...phoneUser, frozen: false } },
    "POST /v1/links/verify": (c) => (c.body.token === "fxm_tr_good" ? { body: { valid: true, user_id: "usr_tr_1", identifier: { kind: "email", value: "a@b.com" } } } : err(410, "link_stale")),
  });
  const admin = new FoxLoginAdmin({ secretKey: "sk_live_x", fetch: f, baseUrl: "https://api.test" });

  const u = await admin.users.create("app_1", { phone: "+905321234567", phoneVerified: true, country: "TR" });
  assert.equal(u.email, null);
  const created = f.last("/v1/applications/app_1/users").body;
  assert.equal(created.phone, "+905321234567");
  assert.equal(created.phone_verified, true);
  assert.equal("email" in created, false);
  await assert.rejects(admin.users.create("app_1", { country: "TR" }), (e) => e.code === ErrorCodes.missingIdentifier);

  const labels = await admin.users.setLabels("app_1", "usr_tr_1", { plan: "pro", roles: ["a", "b"] });
  assert.deepEqual(labels, { plan: "pro", roles: ["a", "b"] });
  const put = f.last("/v1/applications/app_1/users/usr_tr_1/labels");
  assert.deepEqual([put.method, put.body, put.headers.authorization], ["PUT", { plan: "pro", roles: ["a", "b"] }, "Bearer sk_live_x"]);

  await admin.users.list("app_1", { emailVerified: false, phoneVerified: false, limit: 10 });
  const q = f.last("/v1/applications/app_1/users").search;
  assert.deepEqual([q.get("email_verified"), q.get("phone_verified"), q.get("limit")], ["false", "false", "10"]);

  await assert.rejects(admin.users.update("app_1", "usr_tr_1", { profile: { phone: "+491" } }), (e) => e.status === 409 && e.code === ErrorCodes.identifierChangeRequired);
  const added = await admin.users.identifiers.add("app_1", "usr_tr_1", { kind: "email", value: "a@b.com" });
  assert.equal(added.status, "approval_requested");
  assert.deepEqual(f.last("/v1/applications/app_1/users/usr_tr_1/identifiers").body, { kind: "email", value: "a@b.com" });
  assert.equal((await admin.users.identifiers.list("app_1", "usr_tr_1")).identifiers.length, 1);
  await admin.users.identifiers.update("app_1", "usr_tr_1", "idn_1", { primary: true });
  await assert.rejects(admin.users.identifiers.delete("app_1", "usr_tr_1", "idn_1"), (e) => e.code === ErrorCodes.lastIdentifier);
  assert.equal((await admin.users.unfreeze("app_1", "usr_tr_1")).frozen, false);

  const ok = await admin.links.verify("fxm_tr_good", { expectEmail: "a@b.com", expectUserId: "usr_tr_1" });
  assert.deepEqual(ok, { valid: true, user_id: "usr_tr_1", identifier: { kind: "email", value: "a@b.com" } });
  assert.deepEqual(f.last("/v1/links/verify").body, { token: "fxm_tr_good", expect_email: "a@b.com", expect_user_id: "usr_tr_1" });
  assert.deepEqual(f.last("/v1/links/verify").host, "api.test");
  await assert.rejects(admin.links.verify("fxm_tr_old"), (e) => e.status === 410 && e.code === ErrorCodes.linkStale && refusalOf(e).code === "link_stale");
  assert.deepEqual(f.last("/v1/links/verify").body, { token: "fxm_tr_old" });
});
