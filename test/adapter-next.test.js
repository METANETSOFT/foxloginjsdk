import { test } from "node:test";
import * as nodeModule from "node:module";

// The Next.js adapter tests stand in for next/headers and next/navigation with
// module.registerHooks, which Node has from 22.15 / 23.5 on. Older Node (20) skips them.
if (typeof nodeModule.registerHooks === "function") {
  await import("./adapter-next.impl.js");
} else {
  test("next adapter (needs module.registerHooks, Node >= 22.15)", { skip: "module.registerHooks is missing" }, () => {});
}
