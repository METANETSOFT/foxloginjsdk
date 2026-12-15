// DEPRECATED. The sign-in phone on "My profile" (`profile.phone`, the number SMS sign-in texts
// a code to), proved with a texted code and a step-up through `client.profile.phone.*`
// (security review 2026-12, issue #3962). The Fox Login server has no `client.profile.phone.*`
// operations: since 2026-12-15 the sign-in phone, like every identifier, changes only through
// the identifier change flow — a strong factor (authenticator app, passkey or recovery code;
// SMS and email codes never count), then a code texted to the new number; no code to the old
// number. `updateProfile({ profile: { phone } })` refuses the sign-in phone with `409
// identifier_change_2fa_required`. Use `foxlogin/frontend/identifiers`:
// `startIdentifierChange({ action: "add" | "change" | "delete", kind: "phone", ... })`,
// `submitFactor`, `confirmIdentifierChange`. These exports stay for compatibility only.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { normalizePhone } from "./validate.js";
import type { User } from "./types.js";

/**
 * @deprecated Use `startIdentifierChange({ action: "add" | "change", kind: "phone", value, identifierId? })`
 * (a strong factor, then the code texted to the new number).
 *
 * Starts proving a new sign-in phone: a fresh proof of the user (step-up, same as
 * `stepUp()`), then a code texted to the number. One pending number at a time. Throws `403
 * reauthentication_required` when the session is not fresh enough — call `stepUp()` first.
 */
export async function startProfilePhone(fox: FoxLoginFrontend, input: { phone: string }): Promise<{ status: "code_sent" }> {
  const phone = normalizePhone(input.phone);
  if (!phone) throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905****4567.", details: { field: "phone" } });
  return fox.authed("client.profile.phone.start", { phone });
}

/**
 * @deprecated Use the identifier change flow: `startIdentifierChange({ action: "add" | "change",
 * kind: "phone", ... })`, `submitFactor`, then `confirmIdentifierChange(changeId, { code })`.
 *
 * Finishes proving the pending phone: the code makes it the sign-in phone. Also needs a
 * fresh proof (the session may have aged since `startProfilePhone`).
 */
export async function confirmProfilePhone(fox: FoxLoginFrontend, input: { code: string }): Promise<User> {
  const u = await fox.authed<User>("client.profile.phone.confirm", { code: input.code });
  await fox.updateStoredUser(u);
  return u;
}

/**
 * @deprecated Use `startIdentifierChange({ action: "delete", kind: "phone", identifierId })`, then
 * `submitFactor` and `confirmIdentifierChange`.
 *
 * Drops the sign-in phone (a fresh proof of the user; no code, there is nothing to prove).
 */
export async function removeProfilePhone(fox: FoxLoginFrontend): Promise<User> {
  const u = await fox.authed<User>("client.profile.phone.remove", {});
  await fox.updateStoredUser(u);
  return u;
}
