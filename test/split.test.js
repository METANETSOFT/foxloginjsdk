import { test } from "node:test";
import assert from "node:assert/strict";
import { FoxLoginFrontend } from "../dist/frontend.js";
import { FoxLogin } from "../dist/index.js";
import { FoxLogin as FoxLoginAll } from "../dist/frontend-all.js";
import { sendSmsCode } from "../dist/sms.js";
import { listPasskeys } from "../dist/passkeys.js";
import { handleRedirect } from "../dist/social.js";
import { handleMagicLinkRedirect } from "../dist/magic-link.js";
import { FoxLoginServer, FoxLoginAdmin } from "../dist/server.js";

const json = (b) => new Response(JSON.stringify(b), { headers: { "content-type": "application/json" } });

test("foxlogin/frontend is the core without feature methods", () => {
  const f = new FoxLoginFrontend({ publishableKey: "pk_live_eu_x" });
  assert.equal(typeof f.signIn, "function");
  assert.equal(typeof f.getToken, "function");
  for (const m of ["registerPasskey", "signInWithGoogle", "sendMagicLink", "setupTotp", "sendSmsCode", "signInWithHostedPage", "acceptInvitation"]) assert.equal(f[m], undefined, m);
});

test("FoxLogin (root and frontend/all) is the frontend with every feature", () => {
  assert.equal(FoxLogin, FoxLoginAll);
  const f = new FoxLogin({ publishableKey: "pk_live_eu_x" });
  assert.ok(f instanceof FoxLoginFrontend);
  for (const m of ["registerPasskey", "signInWithGoogle", "sendMagicLink", "setupTotp", "sendSmsCode", "signInWithHostedPage", "acceptInvitation", "handleRedirect"]) assert.equal(typeof f[m], "function", m);
});

test("feature functions take the client as first argument", async () => {
  const calls = [];
  const fetch = async (u, init) => { calls.push([String(u), init?.body]); return json(String(u).includes("/v1/client/locate") ? { region: "EU", host: "https://eu.auth.foxlogin.app" } : { status: "code_sent" }); };
  const f = new FoxLoginFrontend({ publishableKey: "pk_live_eu_x", fetch, regionHosts: { EU: "https://eu.auth.foxlogin.app" } });
  assert.deepEqual(await sendSmsCode(f, { phone: "+90 532 123 45 67" }), { status: "code_sent" });
  assert.ok(calls.some(([u, b]) => u.endsWith("/v1/client/sign_in/sms") && String(b).includes("+905321234567")));
  await assert.rejects(listPasskeys(f), { code: "signed_out" });
});

test("social handleRedirect ignores magic links; magic-link handles them; FoxLogin does both", async () => {
  const f = new FoxLoginFrontend({ publishableKey: "pk_live_eu_x" });
  assert.equal(await handleRedirect(f, "https://a.example/cb?fox_magic=t&fox_region=EU"), null);
  assert.equal(await handleMagicLinkRedirect(f, "https://a.example/cb?fox_code=c"), null);
  const fetch = async () => new Response(JSON.stringify({ error: { code: "link_other_browser", message: "x" } }), { status: 400, headers: { "content-type": "application/json" } });
  const full = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch, regionHosts: { EU: "https://eu.auth.foxlogin.app" } });
  assert.deepEqual(await full.handleRedirect("https://a.example/cb?fox_magic=t&fox_region=EU"), { status: "link_other_browser" });
});

test("foxlogin/server: FoxLoginServer is FoxLoginAdmin", () => {
  assert.equal(FoxLoginServer, FoxLoginAdmin);
});
