import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement as h } from "react";
import { renderToString } from "react-dom/server";
import { FoxLoginProvider, useAuth, useUser, useFoxLogin, SignedOut } from "../dist/react.js";
import { clientOptions } from "./adapter-helpers.js";

// Server rendering, in its own process (react-dom/server and react-test-renderer must not share one).

function Probe() {
  const a = useAuth();
  const u = useUser();
  return h("p", null, `${a.status}|${u.isSignedIn}|${u.user?.email ?? "-"}`);
}

test("react: SSR renders the loading state and touches no window", () => {
  assert.equal(typeof globalThis.window, "undefined");
  const html = renderToString(h(FoxLoginProvider, { options: clientOptions() }, h(Probe), h(SignedOut, null, "out")));
  assert.match(html, /loading\|false\|-/);
  assert.doesNotMatch(html, /out/);
});

test("react: useFoxLogin outside a provider throws", () => {
  function Bad() {
    useFoxLogin();
    return null;
  }
  assert.throws(() => renderToString(h(Bad)), /FoxLoginProvider/);
});

