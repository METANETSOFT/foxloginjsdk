import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement as h } from "react";
import TestRenderer from "react-test-renderer";
import { FoxLoginFrontend } from "../dist/frontend.js";
import { FoxLogin } from "../dist/index.js";
import { FoxLoginProvider, useAuth, useUser, useFoxLogin, SignedIn, SignedOut, Protect, withAuth } from "../dist/react.js";
import * as nextClient from "../dist/next-client.js";
import { clientOptions, tick } from "./adapter-helpers.js";

globalThis.IS_REACT_ACT_ENVIRONMENT = true;
const { act, create } = TestRenderer;

// react-test-renderer prints a deprecation notice; keep the test output readable.
const origError = console.error;
console.error = (...a) => (String(a[0]).includes("react-test-renderer is deprecated") ? undefined : origError(...a));

function Probe() {
  const a = useAuth();
  const u = useUser();
  return h("p", null, `${a.status}|${u.isSignedIn}|${u.user?.email ?? "-"}`);
}

const app = (fox, extra = null) =>
  h(FoxLoginProvider, { client: fox }, h(Probe), h(SignedIn, null, h("i", null, "in")), h(SignedOut, null, h("i", null, "out")), extra);

const text = (r) => JSON.stringify(r.toJSON());

test("react: loading, then signed out, signed in and out again", async () => {
  const fox = new FoxLoginFrontend(clientOptions());
  let r;
  await act(async () => {
    r = create(app(fox));
  });
  await act(tick);
  assert.match(text(r), /signed_out\|false\|-/);
  assert.match(text(r), /"out"/);
  await act(() => fox.signIn({ email: "a@b.com", password: "pw" }));
  assert.match(text(r), /signed_in\|true\|a@b\.com/);
  assert.match(text(r), /"in"/);
  assert.doesNotMatch(text(r), /"out"/);
  await act(() => fox.signOut());
  assert.match(text(r), /signed_out/);
});

test("react: the provider makes a client from options; useFoxLogin types the class", async () => {
  let seen;
  function Grab() {
    seen = useFoxLogin();
    return null;
  }
  await act(async () => {
    create(h(FoxLoginProvider, { options: clientOptions() }, h(Grab)));
  });
  assert.ok(seen instanceof FoxLoginFrontend);
  const full = new FoxLogin(clientOptions());
  await act(async () => {
    create(h(FoxLoginProvider, { client: full }, h(Grab)));
  });
  assert.equal(seen, full);
});

test("react: Protect and withAuth show fallback, loading and children", async () => {
  const fox = new FoxLoginFrontend(clientOptions());
  const Secret = withAuth(() => h("b", null, "secret"), { fallback: "nope" });
  let r;
  await act(async () => {
    r = create(h(FoxLoginProvider, { client: fox }, h(Protect, { fallback: "fb", loading: "ld", condition: (u) => u.email_verified }, "kids"), h(Secret)));
  });
  await act(tick);
  assert.deepEqual(r.toJSON(), ["fb", "nope"]);
  await act(() => fox.signIn({ email: "a@b.com", password: "pw" }));
  assert.match(text(r), /kids/);
  assert.match(text(r), /secret/);
  assert.equal(Secret.displayName.startsWith("withAuth("), true);
});

test("react: a token refresh does not re-render (same snapshot)", async () => {
  const fox = new FoxLoginFrontend(clientOptions());
  let renders = 0;
  function Count() {
    useAuth();
    renders++;
    return null;
  }
  await act(async () => {
    create(h(FoxLoginProvider, { client: fox }, h(Count)));
  });
  await act(() => fox.signIn({ email: "a@b.com", password: "pw" }));
  const before = renders;
  await act(async () => fox.emit());
  assert.equal(renders, before);
});

test("next/client re-exports the React bindings and the session sync", () => {
  assert.equal(nextClient.useAuth, useAuth);
  assert.equal(nextClient.FoxLoginProvider, FoxLoginProvider);
  assert.equal(typeof nextClient.FoxLoginSessionSync, "function");
  assert.equal(typeof nextClient.useSessionSync, "function");
});

test("next/client: FoxLoginSessionSync posts the token, clears the cookie on sign-out", async () => {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (u, init) => {
    calls.push([String(u), init.method, init.headers?.authorization ?? null]);
    return new Response(JSON.stringify({ changed: true }), { headers: { "content-type": "application/json" } });
  };
  try {
    const fox = new FoxLoginFrontend(clientOptions());
    const changes = [];
    let r;
    await act(async () => {
      r = create(h(FoxLoginProvider, { client: fox }, h(nextClient.FoxLoginSessionSync, { endpoint: "/api/s", onChange: (s) => changes.push(s) })));
    });
    await act(tick);
    await act(() => fox.signIn({ email: "a@b.com", password: "pw" }));
    await act(tick);
    await act(() => fox.signOut());
    await act(tick);
    assert.deepEqual(calls, [["/api/s", "DELETE", null], ["/api/s", "POST", "Bearer at1"], ["/api/s", "DELETE", null]]);
    assert.deepEqual(changes, [false, true, false]);
    await act(async () => r.unmount());
  } finally {
    globalThis.fetch = realFetch;
  }
});
