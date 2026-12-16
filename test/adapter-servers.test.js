import { test } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import * as ex from "../dist/express.js";
import * as hn from "../dist/hono.js";
import * as fy from "../dist/fastify.js";
import { tokens } from "./adapter-helpers.js";

const { jwks, sign } = await tokens();
const opts = { jwks, multiApp: true };

test("express: requireAuth answers 401 or sets req.foxUser; optionalAuth goes on", async () => {
  const app = express();
  app.get("/me", ex.requireAuth(opts), (req, res) => res.json({ sub: req.foxUser.sub }));
  app.get("/maybe", ex.optionalAuth(opts), (req, res) => res.json({ user: req.foxUser?.sub ?? null }));
  const server = app.listen(0);
  await new Promise((r) => server.once("listening", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const no = await fetch(`${base}/me`);
    assert.equal(no.status, 401);
    assert.deepEqual(await no.json(), { error: { code: "signed_out", message: "Sign in first." } });
    const bad = await fetch(`${base}/me`, { headers: { authorization: "Bearer a.b.c" } });
    assert.equal((await bad.json()).error.code, "invalid_token");
    const t = await sign();
    assert.deepEqual(await (await fetch(`${base}/me`, { headers: { authorization: `Bearer ${t}` } })).json(), { sub: "usr_eu_1" });
    assert.deepEqual(await (await fetch(`${base}/me`, { headers: { cookie: `foxlogin_token=${t}` } })).json(), { sub: "usr_eu_1" });
    assert.deepEqual(await (await fetch(`${base}/maybe`)).json(), { user: null });
    assert.deepEqual(await (await fetch(`${base}/maybe`, { headers: { authorization: `Bearer ${t}` } })).json(), { user: "usr_eu_1" });
  } finally {
    server.close();
  }
});

test("hono: requireAuth sets c.var.foxUser; options can come from the context", async () => {
  const app = new Hono();
  app.use("/api/*", hn.requireAuth(opts));
  app.get("/api/me", (c) => c.json({ sub: c.var.foxUser.sub }));
  app.get("/open", hn.optionalAuth(opts), (c) => c.json({ user: c.var.foxUser?.sub ?? null }));
  app.get("/env", hn.requireAuth((c) => ({ jwks, applicationId: c.req.header("x-app") })), (c) => c.json({ ok: true }));
  const no = await app.request("/api/me");
  assert.equal(no.status, 401);
  assert.equal((await no.json()).error.code, "signed_out");
  const t = await sign();
  assert.deepEqual(await (await app.request("/api/me", { headers: { authorization: `Bearer ${t}` } })).json(), { sub: "usr_eu_1" });
  assert.deepEqual(await (await app.request("/api/me", { headers: { cookie: `foxlogin_token=${t}` } })).json(), { sub: "usr_eu_1" });
  assert.deepEqual(await (await app.request("/open")).json(), { user: null });
  assert.equal((await app.request("/env", { headers: { authorization: `Bearer ${t}`, "x-app": "app_1" } })).status, 200);
  const wrong = await app.request("/env", { headers: { authorization: `Bearer ${t}`, "x-app": "app_2" } });
  assert.equal((await wrong.json()).error.code, "wrong_application");
});

test("fastify: the plugin adds foxAuth / foxOptionalAuth and request.foxUser", async () => {
  const app = Fastify();
  await app.register(fy.foxLogin, opts);
  app.get("/me", { preHandler: app.foxAuth }, async (req) => ({ sub: req.foxUser.sub }));
  app.get("/maybe", { preHandler: app.foxOptionalAuth }, async (req) => ({ user: req.foxUser?.sub ?? null }));
  app.get("/plain", { preHandler: fy.requireAuth(opts) }, async (req) => ({ sub: req.foxUser.sub }));
  const no = await app.inject({ url: "/me" });
  assert.equal(no.statusCode, 401);
  assert.deepEqual(no.json(), { error: { code: "signed_out", message: "Sign in first." } });
  const t = await sign();
  assert.deepEqual((await app.inject({ url: "/me", headers: { authorization: `Bearer ${t}` } })).json(), { sub: "usr_eu_1" });
  assert.deepEqual((await app.inject({ url: "/me", headers: { cookie: `foxlogin_token=${t}` } })).json(), { sub: "usr_eu_1" });
  assert.deepEqual((await app.inject({ url: "/maybe" })).json(), { user: null });
  assert.deepEqual((await app.inject({ url: "/plain", headers: { authorization: `Bearer ${t}` } })).json(), { sub: "usr_eu_1" });
  await app.close();
});
