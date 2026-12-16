// The sign-in phone on "My profile" is proved with a texted code and a fresh proof of the
// user (issue #3962): startProfilePhone -> confirmProfilePhone, and removeProfilePhone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { FoxLogin, FoxLoginError, normalizePhone } from "../dist/index.js";

const user = { id: "usr_eu_1", region: "EU", email: "a@b.com", email_verified: true, name: null, profile: { phone: null }, country: "DE", status: "active", labels: {}, created_at: "2026-12-02T00:00:00Z", last_sign_in_at: null };
const pair = (n) => ({ session_id: `ses_${n}`, access_token: `at${n}`, refresh_token: `rt${n}`, token_type: "Bearer", expires_in: 600 });

function mockFetch(routes) {
  const calls = [];
  const fn = async (url, init = {}) => {
    const u = new URL(url);
    if (u.pathname === "/.well-known/foxlogin-configuration") return new Response("{}", { status: 404 });
    calls.push({ url, path: u.pathname, init, body: init.body ? JSON.parse(init.body) : undefined });
    const r = routes[u.pathname];
    if (!r) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const { status = 200, body } = typeof r === "function" ? await r(calls.at(-1)) : r;
    return new Response(status === 204 ? null : JSON.stringify(body), { status });
  };
  fn.calls = calls;
  return fn;
}

test("profile phone: start needs a fresh proof, confirm with the code updates the stored user, remove drops it", async () => {
  let fresh = false;
  const f = mockFetch({
    "/v1/client/sign_in": { body: { user, ...pair(1) } },
    "/v1/client/profile/phone/start": (c) =>
      fresh
        ? { status: 202, body: { status: "code_sent" } }
        : { status: 403, body: { error: { code: "reauthentication_required", message: "x", details: { max_age_seconds: 600, second_factor: false } } } },
    "/v1/client/profile/phone/confirm": (c) => (c.body.code === "111111" ? { body: { ...user, profile: { phone: "confirmed-number" } } } : { status: 400, body: { error: { code: "invalid_code", message: "x" } } }),
    "/v1/client/profile/phone/remove": { body: { ...user, profile: { phone: null } } },
  });
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: f });
  await fox.signIn({ email: "a@b.com", password: "pw" });

  // A stolen token without a fresh proof cannot even start proving a number it does not hold.
  await assert.rejects(fox.startProfilePhone({ phone: "+90 532 123 45 67" }), (e) => e instanceof FoxLoginError && e.code === "reauthentication_required");
  fresh = true;
  assert.deepEqual(await fox.startProfilePhone({ phone: "+90 532 123 45 67" }), { status: "code_sent" });
  assert.deepEqual(f.calls.at(-1).body, { phone: normalizePhone("+90 532 123 45 67") });
  assert.equal(f.calls.at(-1).init.headers.authorization, "Bearer at1");

  await assert.rejects(fox.startProfilePhone({ phone: "0532" }), (e) => e.code === "invalid_field");

  await assert.rejects(fox.confirmProfilePhone({ code: "000000" }), (e) => e.code === "invalid_code");
  const confirmed = await fox.confirmProfilePhone({ code: "111111" });
  assert.equal(confirmed.profile.phone, "confirmed-number");
  assert.equal(fox.user.profile.phone, "confirmed-number", "the stored session user is updated, like updateProfile does");

  const removed = await fox.removeProfilePhone();
  assert.equal(removed.profile.phone, null);
  assert.equal(fox.user.profile.phone, null);
});
