// Two-factor authentication: authenticator app (TOTP), SMS and email codes as second factors, step-up.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { normalizePhone } from "./validate.js";
import type { User, Session, StepUpResult } from "./types.js";

/**
 * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
 * For the signed-in user, or with `mfaToken` from `mfa_setup_required` during a sign-in in an
 * application that requires 2FA. Not active until `enableTotp`.
 */
export async function setupTotp(fox: FoxLoginFrontend, input: { mfaToken?: string } = {}): Promise<{ secret: string; otpauthUrl: string }> {
  const r = await fox.mfaCall<{ secret: string; otpauth_url: string }>("client.mfa.totp.setup", {}, input.mfaToken);
  return { secret: r.secret, otpauthUrl: r.otpauth_url };
}

/**
 * Turns 2FA on with the first code from the authenticator app. Returns the one-time recovery
 * codes (empty when the application turned them off) — show them once. With `mfaToken` the
 * waiting sign-in finishes too and `user` is the signed-in user.
 */
export async function enableTotp(fox: FoxLoginFrontend, input: { code: string; mfaToken?: string }): Promise<{ recoveryCodes: string[]; user: User | null }> {
  const r = await fox.mfaCall<{ recovery_codes: string[] } & Partial<Session>>("client.mfa.totp.enable", { code: input.code }, input.mfaToken);
  let user: User | null = null;
  if (input.mfaToken && r.user && r.access_token) {
    const host = fox.mfaHosts.get(input.mfaToken) ?? (await fox.entryHost());
    fox.mfaHosts.delete(input.mfaToken);
    await fox.save(r.user, r as Session, host);
    user = r.user;
  }
  return { recoveryCodes: r.recovery_codes ?? [], user };
}

/** Turns 2FA off for the signed-in user; needs a current code (or a recovery code). */
export async function disableTotp(fox: FoxLoginFrontend, input: { code: string }): Promise<void> {
  await fox.mfaCall<void>("client.mfa.totp.disable", { code: input.code });
}

/** Second step by SMS, part 1: sends the code to the user's enrolled phone; then `verifyMfa` with `factor: "sms"`. */
export function sendMfaSmsCode(fox: FoxLoginFrontend, input: { mfaToken: string }): Promise<{ status: "code_sent" }> {
  return fox.post("client.sign_in.mfa.sms", { mfa_token: input.mfaToken }, fox.mfaHosts.get(input.mfaToken));
}

/**
 * Starts enrolling a phone as a second factor: sends it a code. For the signed-in user, or
 * with `mfaToken` from `mfa_setup_required`. Not a factor until `enableSmsMfa`.
 */
export async function setupSmsMfa(fox: FoxLoginFrontend, input: { phone: string; mfaToken?: string }): Promise<{ status: "code_sent" }> {
  const phone = normalizePhone(input.phone);
  if (!phone) throw new FoxLoginError({ status: 0, code: "invalid_field", message: "phone: an international number such as +905321234567.", details: { field: "phone" } });
  return fox.mfaCall("client.mfa.sms.setup", { phone }, input.mfaToken);
}

/**
 * Confirms the phone with the code. `phone` comes back with the middle hidden. With
 * `mfaToken` the waiting sign-in finishes too and `user` is the signed-in user.
 */
export async function enableSmsMfa(fox: FoxLoginFrontend, input: { code: string; mfaToken?: string }): Promise<{ factor: "sms"; phone: string; user: User | null }> {
  const r = await fox.mfaCall<{ factor: "sms"; phone: string } & Partial<Session>>("client.mfa.sms.enable", { code: input.code }, input.mfaToken);
  let user: User | null = null;
  if (input.mfaToken && r.user && r.access_token) {
    const host = fox.mfaHosts.get(input.mfaToken) ?? (await fox.entryHost());
    fox.mfaHosts.delete(input.mfaToken);
    await fox.save(r.user, r as Session, host);
    user = r.user;
  }
  return { factor: "sms", phone: r.phone, user };
}

/** Sends a code to the signed-in user's enrolled phone, before `removeSmsMfa`. */
export function sendSmsMfaCode(fox: FoxLoginFrontend): Promise<{ status: "code_sent" }> {
  return fox.mfaCall("client.mfa.sms.send", {});
}

/**
 * Sends a code to the signed-in user's second-factor phone for `stepUp({ code, factor:
 * "sms" })`. (During a sign-in, before there is a session, it is `sendMfaSmsCode`.) The
 * server limits it: `rate_limited`, `sms_limit_reached`, `mfa_locked` (see `refusalOf`).
 */
export function sendStepUpSmsCode(fox: FoxLoginFrontend): Promise<{ status: "code_sent" }> {
  return sendSmsMfaCode(fox);
}

/** Removes the phone as a second factor; needs a code from `sendSmsMfaCode`. */
export async function removeSmsMfa(fox: FoxLoginFrontend, input: { code: string }): Promise<void> {
  await fox.mfaCall<void>("client.mfa.sms.remove", { code: input.code });
}

/**
 * Second step by email, part 1: sends a code to the user's verified address; then `verifyMfa`
 * with `factor: "email"`. Offered (in `factors`) only after a first step that did not prove the
 * mailbox (a password or an SMS code), so not after an email code or a sign-in link.
 */
export function sendMfaEmailCode(fox: FoxLoginFrontend, input: { mfaToken: string }): Promise<{ status: "code_sent" }> {
  return fox.post("client.sign_in.mfa.email", { mfa_token: input.mfaToken }, fox.mfaHosts.get(input.mfaToken));
}

/**
 * Starts turning on email codes as a second factor: sends a code to the account's verified
 * address (the application must allow it: `mfa_email_disabled`; the address must be verified:
 * `email_not_verified`). For the signed-in user, or with `mfaToken` from `mfa_setup_required`.
 * Not a factor until `enableEmailMfa`.
 */
export function setupEmailMfa(fox: FoxLoginFrontend, input: { mfaToken?: string } = {}): Promise<{ status: "code_sent" }> {
  return fox.mfaCall("client.mfa.email.setup", {}, input.mfaToken);
}

/** Confirms with the emailed code. With `mfaToken` the waiting sign-in finishes too and `user` is the signed-in user. */
export async function enableEmailMfa(fox: FoxLoginFrontend, input: { code: string; mfaToken?: string }): Promise<{ factor: "email"; user: User | null }> {
  const r = await fox.mfaCall<{ factor: "email" } & Partial<Session>>("client.mfa.email.enable", { code: input.code }, input.mfaToken);
  let user: User | null = null;
  if (input.mfaToken && r.user && r.access_token) {
    const host = fox.mfaHosts.get(input.mfaToken) ?? (await fox.entryHost());
    fox.mfaHosts.delete(input.mfaToken);
    await fox.save(r.user, r as Session, host);
    user = r.user;
  }
  return { factor: "email", user };
}

/**
 * Sends a code to the signed-in user's address, before `removeEmailMfa` or for `stepUp({ code,
 * factor: "email" })`. (During a sign-in it is `sendMfaEmailCode`.) Limited per minute and per
 * day: `rate_limited` (see `refusalOf`).
 */
export function sendEmailMfaCode(fox: FoxLoginFrontend): Promise<{ status: "code_sent" }> {
  return fox.mfaCall("client.mfa.email.send", {});
}

/** Turns email codes off as a second factor; needs a code from `sendEmailMfaCode`. */
export async function removeEmailMfa(fox: FoxLoginFrontend, input: { code: string }): Promise<void> {
  await fox.mfaCall<void>("client.mfa.email.remove", { code: input.code });
}

/** What `POST /v1/client/step_up` and `…/step_up/passkey/verify` answer. */
export type StepUpResponse = { session_id: string; access_token: string; expires_in: number; auth_time: number; amr: string[]; mfa: boolean };

/**
 * Confirms it is still the user before a sensitive action: send exactly one of `password`
 * and `code` (a current authenticator code or a recovery code, or, with `factor: "sms"`, the
 * code `sendStepUpSmsCode` sent, or, with `factor: "email"`, the code `sendEmailMfaCode` sent;
 * refused with `mfa_email_not_independent` in a session whose first step was the mailbox;
 * `factor: "recovery_code"` for a recovery code, which is used up). A passkey uses
 * `stepUpWithPasskey` from `foxlogin/frontend/passkeys`. `factor` is sent only when given. The session gets a fresh access token whose
 * `auth_time` is now (a code also sets `mfa` and `mfa_time`); `getToken()` returns it and
 * your backend checks those claims. The refresh token does not change.
 */
export async function stepUp(fox: FoxLoginFrontend, input: { password: string } | { code: string; factor?: "totp" | "recovery_code" | "sms" | "email" }): Promise<StepUpResult> {
  const body = "password" in input ? { password: input.password } : { code: input.code, ...(input.factor ? { factor: input.factor } : {}) };
  return applyStepUp(fox, await fox.authed<StepUpResponse>("client.step_up", body));
}

/** Keeps the fresh access token of a step-up as the session's, and returns its facts. */
export async function applyStepUp(fox: FoxLoginFrontend, r: StepUpResponse): Promise<StepUpResult> {
  if (fox.session) {
    fox.session = { ...fox.session, access_token: r.access_token, expires_at: Date.now() + r.expires_in * 1000, session_id: r.session_id ?? fox.session.session_id };
    await fox.storage.set(fox.storageKey, JSON.stringify(fox.session));
    fox.emit();
  }
  return { authTime: r.auth_time, amr: r.amr ?? [], mfa: Boolean(r.mfa) };
}
