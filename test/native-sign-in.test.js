import { test } from "node:test";
import assert from "node:assert/strict";
import { FoxLogin, createNativeNonce, sha256Hex } from "../dist/index.js";
import { FoxLoginFrontend } from "../dist/frontend.js";
import { signInWithIdToken } from "../dist/social.js";

const json = (b) => new Response(JSON.stringify(b), { headers: { "content-type": "application/json" } });
const user = {
  id: "usr_eu1_8f2c91a7", region: "EU", email: "elif@example.com", email_verified: true, name: "Elif Kaya",
  country: "NL", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null,
};

test("createNativeNonce: random base64url, hashed is its SHA-256 hex", async () => {
  const a = await createNativeNonce();
  const b = await createNativeNonce();
  assert.notEqual(a.raw, b.raw);
  assert.match(a.raw, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(a.hashed, await sha256Hex(a.raw));
  assert.equal(await sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

test("signInWithIdToken sends the token and reads each answer", async () => {
  const bodies = [];
  const fetch = async (u, init) => {
    const url = String(u);
    if (!url.endsWith("/v1/client/oauth/native")) return new Response("", { status: 404 });
    const body = JSON.parse(init.body);
    bodies.push(body);
    if (body.name) return json({ status: "country_required", ticket: "fxc_1" });
    if (body.country) return json({ user, session_id: "ses_1", access_token: "at1", refresh_token: "rt1", token_type: "Bearer", expires_in: 600 });
    return json({ status: "link_required", ticket: "fxl_1", region: "eu" });
  };
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch, regionHosts: { EU: "https://eu.auth.foxlogin.app" } });
  assert.deepEqual(await fox.signInWithIdToken({ provider: "apple", idToken: "tok", nonce: "n-1234567890abcdef", name: "  Elif Kaya " }), { status: "country_required", ticket: "fxc_1" });
  assert.deepEqual(await fox.signInWithIdToken({ provider: "google", idToken: "tok", nonce: "n-1234567890abcdef" }), { status: "link_required", ticket: "fxl_1", region: "eu" });
  const done = await fox.signInWithIdToken({ provider: "google", idToken: "tok", nonce: "n-1234567890abcdef", country: "NL" });
  assert.equal(done.status, "signed_in");
  assert.equal(await fox.getToken(), "at1");
  assert.deepEqual(bodies[0], { provider: "apple", id_token: "tok", nonce: "n-1234567890abcdef", name: "Elif Kaya" });
  assert.equal(bodies[2].country, "NL");
});

test("signInWithIdToken refuses other providers before sending; frontend core uses the function", async () => {
  let sent = 0;
  const fetch = async () => { sent++; return new Response("", { status: 404 }); };
  const f = new FoxLoginFrontend({ publishableKey: "pk_live_eu_x", fetch, regionHosts: { EU: "https://eu.auth.foxlogin.app" } });
  assert.equal(f.signInWithIdToken, undefined);
  await assert.rejects(signInWithIdToken(f, { provider: "github", idToken: "tok", nonce: "n-1234567890abcdef" }), { code: "invalid_provider", status: 0 });
  assert.equal(sent, 0);
});
