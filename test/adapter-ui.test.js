import { test } from "node:test";
import assert from "node:assert/strict";
import { createSSRApp, defineComponent, h, nextTick } from "vue";
import { renderToString } from "vue/server-renderer";
import { FoxLoginFrontend } from "../dist/frontend.js";
import { createFoxLogin, useAuth, useUser, useFoxLogin } from "../dist/vue.js";
import { foxLoginStores } from "../dist/svelte.js";
import { clientOptions, tick } from "./adapter-helpers.js";

const Probe = defineComponent({
  setup() {
    const { status } = useAuth();
    const { user } = useUser();
    return () => h("p", `${status.value}|${user.value?.email ?? "-"}`);
  },
});

test("vue: SSR (no window) renders the loading state", async () => {
  assert.equal(typeof globalThis.window, "undefined");
  const app = createSSRApp(Probe).use(createFoxLogin(clientOptions()));
  assert.equal(await renderToString(app), "<p>loading|-</p>");
});

test("svelte: on a server the stores stay loading", () => {
  const { auth, user } = foxLoginStores(new FoxLoginFrontend(clientOptions()));
  const seen = [];
  auth.subscribe((v) => seen.push(v.status))();
  user.subscribe((v) => seen.push(v))();
  assert.deepEqual(seen, ["loading", null]);
});

test("vue and svelte in a page: follow sign-in and sign-out", async (t) => {
  globalThis.window = globalThis;
  t.after(() => delete globalThis.window);

  // Vue
  const fox = new FoxLoginFrontend(clientOptions());
  const plugin = createFoxLogin(fox);
  assert.equal(plugin.client, fox);
  const app = createSSRApp(Probe).use(plugin);
  const { status, isSignedIn, user, getToken } = app.runWithContext(() => useAuth());
  assert.equal(app.runWithContext(() => useFoxLogin()), fox);
  await tick();
  assert.equal(status.value, "signed_out");
  await fox.signIn({ email: "a@b.com", password: "pw" });
  await nextTick();
  assert.equal(isSignedIn.value, true);
  assert.equal(user.value.email, "a@b.com");
  assert.equal(await getToken(), "at1");

  // Svelte stores of the same client
  const { auth, user: userStore, isSignedIn: signedIn } = foxLoginStores(fox);
  const statuses = [];
  const flags = [];
  const off1 = auth.subscribe((v) => statuses.push(v.status));
  const off2 = signedIn.subscribe((v) => flags.push(v));
  let email;
  const off3 = userStore.subscribe((u) => (email = u?.email ?? null));
  assert.equal(email, "a@b.com");
  fox.emit(); // a token refresh: no new values
  await fox.signOut();
  off1();
  off2();
  off3();
  assert.deepEqual(statuses, ["signed_in", "signed_out"]);
  assert.deepEqual(flags, [true, false]);
  assert.equal(email, null);
  assert.equal(status.value, "signed_out");
});

test("vue: composables outside the plugin throw", () => {
  const app = createSSRApp(Probe);
  assert.throws(() => app.runWithContext(() => useAuth()), /createFoxLogin/);
});
