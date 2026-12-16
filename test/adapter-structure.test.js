import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const dist = new URL("../dist/", import.meta.url);
const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

/** Every module a dist file loads: relative files (followed) and packages. */
function graph(file) {
  const files = new Set();
  const packages = new Set();
  const walk = (f) => {
    if (files.has(f)) return;
    files.add(f);
    const src = readFileSync(new URL(f, dist), "utf8").replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
    for (const m of src.matchAll(/^(?:import|export)\b[^\n]*?\bfrom\s*["']([^"']+)["']|^import\s+["']([^"']+)["']|\bawait import\(\s*["']([^"']+)["']\s*\)/gm)) {
      const spec = m[1] ?? m[2] ?? m[3];
      if (spec.startsWith("./")) walk(spec.slice(2));
      else packages.add(spec);
    }
  };
  walk(file);
  return { files, packages };
}

const ADAPTERS = ["react.js", "next.js", "next-client.js", "express.js", "hono.js", "fastify.js", "vue.js", "svelte.js", "auth-store.js", "server-auth.js"];

test("core entry points load no adapter and no framework", () => {
  for (const entry of ["index.js", "frontend.js", "frontend-all.js", "server.js"]) {
    const { files, packages } = graph(entry);
    for (const a of ADAPTERS) assert.ok(!files.has(a), `${entry} loads ${a}`);
    for (const p of packages) assert.ok(p === "jose" || p.startsWith("@noble/post-quantum"), `${entry} imports ${p}`);
  }
});

test("server adapters use Web APIs only (Edge, Workers, Bun, Deno)", () => {
  for (const entry of ["next.js", "hono.js", "server-auth.js"]) {
    const { packages } = graph(entry);
    for (const p of packages) assert.ok(!p.startsWith("node:") && !["fs", "crypto", "http", "buffer"].includes(p), `${entry} imports ${p}`);
    assert.deepEqual([...packages].filter((p) => !["jose", "next/headers", "next/navigation"].includes(p) && !p.startsWith("@noble/post-quantum")), [], entry);
  }
});

test("every adapter is an export with its framework as an optional peer", () => {
  const map = { react: "react", next: "next", express: "express", hono: "hono", fastify: "fastify", vue: "vue" };
  for (const [sub, peer] of Object.entries(map)) {
    assert.ok(pkg.exports[`./${sub}`], sub);
    assert.ok(pkg.peerDependencies[peer], peer);
    assert.equal(pkg.peerDependenciesMeta[peer].optional, true, peer);
  }
  assert.ok(pkg.exports["./next/client"] && pkg.exports["./svelte"]);
  assert.equal(pkg.dependencies.react, undefined);
});

test("client bindings start with \"use client\"", () => {
  for (const f of ["react.js", "next-client.js"]) assert.match(readFileSync(new URL(f, dist), "utf8"), /^"use client";/);
});
