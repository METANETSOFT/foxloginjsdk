import { test } from "node:test";
import assert from "node:assert/strict";
import { FoxLogin } from "../dist/index.js";
import { FoxLoginAdmin, verifyToken } from "../dist/server.js";

const DOC = (root) => ({
  version: 1, issuer: root, management_api: root, callback: root, default_region: "EU",
  regions: { EU: { host: "https://eu-auth-env.foxlogin.app", jwks_uri: "https://eu-auth-env.foxlogin.app/.well-known/jwks.json", status: "active" } },
  jwks_uris: ["https://eu-auth-env.foxlogin.app/.well-known/jwks.json"],
  operations: { "client.app": { method: "GET", path: "/v1/client/app", server: "region" }, "applications.list": { method: "GET", path: "/v1/applications", server: "management" } },
});
function fakeFetch(calls, root) {
  return async (u) => {
    const url = String(u); calls.push(url);
    if (url.endsWith("/.well-known/foxlogin-configuration")) return new Response(JSON.stringify(DOC(root)), { headers: { "content-type": "application/json", "cache-control": "max-age=300" } });
    if (url.endsWith("/.well-known/jwks.json")) return new Response(JSON.stringify({ keys: [] }), { headers: { "content-type": "application/json" } });
    return new Response(JSON.stringify(url.includes("/applications") ? { data: [] } : { id: "app_x" }), { headers: { "content-type": "application/json" } });
  };
}
function withEnv(v, fn) {
  const old = process.env.FOXLOGIN_BASE_URL;
  if (v === undefined) delete process.env.FOXLOGIN_BASE_URL; else process.env.FOXLOGIN_BASE_URL = v;
  return Promise.resolve().then(fn).finally(() => { if (old === undefined) delete process.env.FOXLOGIN_BASE_URL; else process.env.FOXLOGIN_BASE_URL = old; });
}

test("client reads the discovery document from FOXLOGIN_BASE_URL", () => withEnv("https://api-env.foxlogin.app/", async () => {
  const calls = [];
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: fakeFetch(calls, "https://api-env.foxlogin.app") });
  await fox.getAppConfig();
  assert.equal(calls[0], "https://api-env.foxlogin.app/.well-known/foxlogin-configuration");
  assert.equal(calls[1], "https://eu-auth-env.foxlogin.app/v1/client/app");
}));

test("explicit discoveryUrl wins over FOXLOGIN_BASE_URL", () => withEnv("https://api-env.foxlogin.app", async () => {
  const calls = [];
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", discoveryUrl: "https://api-other.foxlogin.app", fetch: fakeFetch(calls, "https://api-other.foxlogin.app") });
  await fox.getAppConfig();
  assert.equal(calls[0], "https://api-other.foxlogin.app/.well-known/foxlogin-configuration");
}));

test("admin uses FOXLOGIN_BASE_URL as base", () => withEnv("https://api-env2.foxlogin.app", async () => {
  const calls = [];
  const admin = new FoxLoginAdmin({ secretKey: "sk_live_eu_x", fetch: fakeFetch(calls, "https://api-env2.foxlogin.app") });
  await admin.applications.list();
  assert.equal(calls[0], "https://api-env2.foxlogin.app/.well-known/foxlogin-configuration");
  assert.ok(calls.includes("https://api-env2.foxlogin.app/v1/applications"));
}));

test("empty FOXLOGIN_BASE_URL is ignored", () => withEnv("  ", async () => {
  const calls = [];
  const fox = new FoxLogin({ publishableKey: "pk_live_eu_x", fetch: fakeFetch(calls, "https://eu.auth.foxlogin.app") });
  await fox.getAppConfig();
  assert.equal(calls[0], "https://eu.auth.foxlogin.app/.well-known/foxlogin-configuration");
}));
