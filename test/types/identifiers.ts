// Compiled (never run) by `npm test`: the flexible sign-in identifier contract as an
// application uses it (nullable email, sign-up results, requirements, identifier changes,
// error codes, server calls).
import { FoxLogin, ErrorCodes, identifierKind } from "../../src/index.js";
import type { ErrorCode, Identifier, IdentifierChange, RequirementsResult, SessionClaims, SignInResult, SignUpResult, User } from "../../src/index.js";
import { FoxLoginAdmin, verifyToken } from "../../src/server.js";
import { listIdentifiers, startIdentifierChange, submitFactor } from "../../src/identifiers.js";

export function contact(u: User): string {
  // email may be null now; phone / username are new.
  return u.email ?? u.phone ?? u.username ?? u.id;
}

export function primaries(u: User): Identifier[] {
  return (u.identifiers ?? []).filter((i) => i.primary && i.state === "active");
}

export async function signUp(fox: FoxLogin): Promise<string> {
  const r: SignUpResult = await fox.signUp({ phone: "+905321234567", country: "TR" });
  if (r.status === "verification_sent") {
    const s = await fox.verifySignUp({ phone: "+905321234567", code: "123456" });
    return s.status;
  }
  await fox.signUp({ username: "ece", password: "pw", country: "TR" });
  await fox.completeSignUp({ username: "ece", country: "TR" });
  return (await fox.completeSignUp({ identifier: "a@b.com", code: "1", password: "pw" })).status;
}

export async function requirements(fox: FoxLogin): Promise<string> {
  const r: SignInResult = await fox.signIn({ identifier: "0532 123 45 67", password: "pw" });
  if (r.status !== "requirements") return r.status;
  const req: RequirementsResult = r;
  if (req.details.fields.length) await fox.updateProfile({ profile: { [req.details.fields[0]!]: "x" } });
  const done = await fox.completeRequirements();
  return done.status === "signed_in" ? done.user.id : (fox.requirements?.requirements.join(",") ?? "");
}

export async function codes(fox: FoxLogin): Promise<void> {
  await fox.sendSignInCode({ identifier: "+905321234567" });
  await fox.verifySignInCode({ identifier: "+905321234567", code: "123456" });
  await fox.startPasswordReset({ identifier: "ece" });
  await fox.confirmPasswordReset({ identifier: "+905321234567", code: "1", password: "pw" });
  await fox.locate({ identifier: "ece" });
  await fox.hostForIdentifier("ece");
}

export async function change(fox: FoxLogin): Promise<IdentifierChange> {
  const list = await listIdentifiers(fox);
  if (!list.factors.totp) throw new Error("enable an authenticator app first");
  const c = await startIdentifierChange(fox, { action: "change", kind: "email", identifierId: list.identifiers[0]!.id, value: "new@b.com" });
  // c.steps: factor, then new_code. submitOldCode is deprecated (legacy changes only) but still typed.
  if (c.steps.some((s) => s.step === "old_code")) await fox.submitOldCode(c.id, "111111");
  await submitFactor(fox, c.id, { totp: "222222" });
  await fox.submitFactor(c.id, { recoveryCode: "abcd-efgh" });
  await fox.confirmIdentifierChange(c.id, { code: "333333" });
  await fox.makeIdentifierPrimary(list.identifiers[0]!.id);
  await fox.disputeIdentifierChange({ token: "t" });
  await fox.restoreIdentifierDispute("dsp_1", { totp: "1" });
  return c;
}

export const code: ErrorCode = ErrorCodes.strongFactorRequired;
export const code2fa: ErrorCode = ErrorCodes.identifierChange2faRequired;
export const kind: "email" | "phone" | "username" = identifierKind("ece").kind;

export async function server(admin: FoxLoginAdmin): Promise<boolean> {
  await admin.users.create("app_1", { phone: "+905321234567", phoneVerified: true, country: "TR" });
  await admin.users.create("app_1", { username: "ece", country: "TR" });
  await admin.users.create("app_1", { username: "guest-k3x9q", password: "pw", country: "TR" });
  await admin.users.setLabels("app_1", "usr_tr_1", { plan: "pro", roles: ["a", "b"] });
  const page = await admin.users.list("app_1", { emailVerified: false, phoneVerified: false });
  await admin.users.identifiers.add("app_1", "usr_tr_1", { kind: "email", value: "a@b.com" });
  await admin.users.unfreeze("app_1", "usr_tr_1");
  const link = await admin.links.verify("fxm_tr_x", { expectEmail: "a@b.com", expectUserId: "usr_tr_1" });
  const claims: SessionClaims = await verifyToken("t");
  return page.partial || link.valid || (claims.req?.length ?? 0) > 0 || claims.preferred_username !== undefined;
}
