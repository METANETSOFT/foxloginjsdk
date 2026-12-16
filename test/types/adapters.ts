// Compiled (never run) by `npm test`: the framework adapters type-check against the frameworks.
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import { createElement } from "react";
import { createSSRApp } from "vue";
import { FoxLogin } from "../../src/index.js";
import { FoxLoginProvider, useAuth, useFoxLogin, withAuth, type AuthSnapshot } from "../../src/react.js";
import { FoxLoginSessionSync } from "../../src/next-client.js";
import { auth, foxLoginProxy, sessionRoute, withSession, type SessionClaims } from "../../src/next.js";
import { requireAuth as expressAuth } from "../../src/express.js";
import { requireAuth as honoAuth, optionalAuth as honoOptional } from "../../src/hono.js";
import { foxLogin } from "../../src/fastify.js";
import { createFoxLogin, useUser } from "../../src/vue.js";
import { foxLoginStores, type Readable } from "../../src/svelte.js";

export function ReactBits(): unknown {
  const fox = useFoxLogin<FoxLogin>();
  void fox.registerPasskey; // feature methods through the generic
  const a = useAuth();
  if (a.status === "signed_in") {
    const email: string | null = a.user.email;
    void email;
  }
  const Page = withAuth((p: { id: string }) => p.id, { fallback: "no" });
  return createElement(FoxLoginProvider, { options: { publishableKey: "pk_live_eu_x" } }, createElement(Page, { id: "1" }), createElement(FoxLoginSessionSync, { onChange: (s: boolean) => void s }));
}

export async function nextBits(): Promise<void> {
  const s: SessionClaims | null = await auth({ applicationId: "app_1" });
  void s;
  const GET = withSession<{ params: Promise<{ id: string }> }>(async (_req, { session, params }) => Response.json({ sub: session.sub, id: (await params).id }));
  void GET;
  const proxy: (req: Request) => Promise<Response | undefined> = foxLoginProxy({ protect: ["/app"], signInUrl: "/sign-in" });
  void proxy;
  const { POST, DELETE } = sessionRoute({ secure: true });
  void POST;
  void DELETE;
}

export function serverBits(): void {
  const app = express();
  app.get("/me", expressAuth(), (req, res) => {
    const sub: string | undefined = req.foxUser?.sub;
    res.json({ sub });
  });

  const h = new Hono();
  h.get("/me", honoAuth(), (c) => c.json({ sub: c.var.foxUser.sub }));
  h.get("/maybe", honoOptional(), (c) => c.json({ sub: c.var.foxUser?.sub ?? null }));

  const f = Fastify();
  void f.register(foxLogin, { applicationId: "app_1" }).after(() => {
    f.get("/me", { preHandler: f.foxAuth }, async (req) => ({ sub: req.foxUser?.sub }));
  });
}

export function uiBits(fox: FoxLogin): void {
  createSSRApp({}).use(createFoxLogin(fox));
  const { user } = useUser();
  void user.value?.email;
  const { auth: a }: { auth: Readable<AuthSnapshot> } = foxLoginStores(fox);
  a.subscribe((s) => void s.status)();
}
