// Sign-in with an SMS code.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { normalizePhone } from "./validate.js";
import type { SignInResult } from "./types.js";

/**
 * SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
 * format, e.g. "+905321234567"). Always resolves to `{status: "code_sent"}`, also when no
 * account has the number. Needs SMS sign-in turned on for the application.
 */
export async function sendSmsCode(fox: FoxLoginFrontend, input: { phone: string }): Promise<{ status: "code_sent" }> {
  const phone = normalizePhone(input.phone);
  if (!phone) throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905321234567.", details: { field: "phone" } });
  return fox.post("client.sign_in.sms", { phone }, await fox.hostForPhone(phone));
}

/** SMS sign-in, step 2: the code from the SMS signs the user in (or asks for 2FA). */
export async function signInWithSms(fox: FoxLoginFrontend, input: { phone: string; code: string }): Promise<SignInResult> {
  const phone = normalizePhone(input.phone) ?? input.phone;
  return fox.completeSignIn("client.sign_in.sms.verify", { phone, code: input.code }, await fox.hostForPhone(phone));
}
