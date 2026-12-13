// Compiled (never run) by `npm test`: the additions of SDK contract 0.11 type-check.
import { FoxLogin } from "../../src/index.js";
import type { AppConfig } from "../../src/index.js";
import { FoxLoginAdmin } from "../../src/server.js";
import type { ApplicationUpdate, TokenAlg } from "../../src/server.js";

export async function signInForm(fox: FoxLogin, identifier: string, password: string): Promise<string> {
  const cfg: AppConfig = await fox.getAppConfig();
  const label = cfg.sign_in.username === true ? "Email or username" : "Email";
  const where: { region: string; host: string } = await fox.locate({ username: identifier });
  await fox.signIn({ email: "a@b.com", password });
  return `${label} ${where.region} ${(await fox.signIn({ identifier, password })).status}`;
}

export async function backend(admin: FoxLoginAdmin, token: string): Promise<string> {
  const alg: TokenAlg = "ML-DSA-44";
  await admin.applications.create({ name: "Kuantum", region: "EU", tokenAlg: alg });
  const patch: ApplicationUpdate = { sign_in: { username: true } };
  await admin.applications.update("app_1", patch);
  const v = await admin.tokens.verify("app_1", token);
  const link: string = (await admin.organization.claimLink()).claim_url;
  return `${v.alg} ${v.claims.sub} ${link}`;
}
