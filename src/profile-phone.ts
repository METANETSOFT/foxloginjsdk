// The sign-in phone on "My profile" (`profile.phone`, the number SMS sign-in texts a code
// to): proved with a texted code and a fresh proof of the user (step-up), so a stolen access
// token cannot plant a number it does not hold and sign in by SMS forever, nor take over
// somebody else's number (security review 2026-12, issue #3962). While the application offers
// SMS sign-in, `updateProfile({ profile: { phone } })` refuses the sign-in phone with `409
// phone_requires_verification`; use these calls instead.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { normalizePhone } from "./validate.js";
import type { User } from "./types.js";

/**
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
 * Finishes proving the pending phone: the code makes it the sign-in phone. Also needs a
 * fresh proof (the session may have aged since `startProfilePhone`).
 */
export async function confirmProfilePhone(fox: FoxLoginFrontend, input: { code: string }): Promise<User> {
  const u = await fox.authed<User>("client.profile.phone.confirm", { code: input.code });
  await fox.updateStoredUser(u);
  return u;
}

/** Drops the sign-in phone (a fresh proof of the user; no code, there is nothing to prove). */
export async function removeProfilePhone(fox: FoxLoginFrontend): Promise<User> {
  const u = await fox.authed<User>("client.profile.phone.remove", {});
  await fox.updateStoredUser(u);
  return u;
}
