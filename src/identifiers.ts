// Sign-in identifiers of the signed-in user: list, add, change, delete, make primary, dispute.
//
//   import { listIdentifiers, startIdentifierChange } from "foxlogin/frontend/identifiers";
//
// Every add / change / delete of an identifier needs a strong factor on the account (an
// authenticator app, a passkey or recovery codes): without one the server answers `403
// strong_factor_required`. The one exception is the first email or phone of an account that
// has none (a username-only account, or a sign-in waiting for `verification_required` / `data_required`): it
// only needs the code sent to the new value. These calls also work with the requirements token
// of a sign-in that answered `status: "requirements"`.
import type { FoxLoginFrontend } from "./client.js";
import type { Identifier, IdentifierChange, IdentifierKind, IdentifierList, PasskeyChallenge, StrongFactor, User } from "./types.js";

/** The server's body for a factor: `{totp}`, `{recovery_code}` or `{passkey_token, credential}`. @internal */
export function factorBody(f: StrongFactor): Record<string, unknown> {
  if ("totp" in f) return { totp: f.totp };
  if ("recoveryCode" in f) return { recovery_code: f.recoveryCode };
  return { passkey_token: f.passkeyToken, credential: f.credential };
}

const changeOf = (r: { change?: IdentifierChange } | IdentifierChange | undefined | null): IdentifierChange =>
  (r && typeof r === "object" && "change" in r && r.change ? r.change : r) as IdentifierChange;

/** The user's identifiers, which strong factors the account has, and whether changes are frozen. */
export function listIdentifiers(fox: FoxLoginFrontend): Promise<IdentifierList> {
  return fox.authedAny<IdentifierList>("client.identifiers.list");
}

/**
 * Starts adding, changing or deleting an identifier. `identifierId` names the value to change
 * or delete; `value` is the new one (add, change). The answer lists the steps. An email or
 * phone add / change: `factor` (`submitFactor` with TOTP, a recovery code or a passkey; SMS
 * and email codes never count), then `new_code` (sent to the new value once the factor is
 * done; then `confirmIdentifierChange`). A delete (any kind) or a username add / change:
 * `factor` only. No code is sent to the old value: the strong factor proves the account. The
 * first email or phone of an account without a verified channel (a guest), or a kind the
 * application requires and the account lacks, needs only `new_code`. Refusals: `403 strong_factor_required`, `423
 * identifiers_frozen`, `409 last_identifier` / `required_identifier`, `402 plan_limit`, `400
 * invalid_phone` / `invalid_username`. A value held by another account is not told apart from
 * a free one until the end (its code is never delivered).
 */
export async function startIdentifierChange(
  fox: FoxLoginFrontend,
  input: { action: "add" | "change" | "delete"; kind: IdentifierKind; identifierId?: string; value?: string },
): Promise<IdentifierChange> {
  const body = { action: input.action, kind: input.kind, ...(input.identifierId ? { identifier_id: input.identifierId } : {}), ...(input.value !== undefined ? { value: input.value } : {}) };
  return changeOf(await fox.authedAny<{ change: IdentifierChange }>("client.identifiers.changes.create", body));
}

/**
 * The legacy `old_code` step: the code sent to the value being changed (or to a verified channel).
 * @deprecated New changes have no `old_code` step (the strong factor proves the account); only
 * changes started before 2026-12-15 carry an `old_code` step. Kept so those can finish.
 */
export async function submitOldCode(fox: FoxLoginFrontend, changeId: string, code: string): Promise<IdentifierChange> {
  return changeOf(await fox.authedAny<{ change: IdentifierChange }>("client.identifiers.changes.old_code", { code }, { change_id: changeId }));
}

/** The `factor` step with a passkey, low level: the options for `navigator.credentials.get`. */
export async function passkeyOptionsForChange(fox: FoxLoginFrontend, changeId: string): Promise<PasskeyChallenge> {
  const r = await fox.authedAny<{ passkey_token: string; options: { publicKey: Record<string, unknown> }; expires_in?: number }>("client.identifiers.changes.passkey.options", undefined, { change_id: changeId });
  return { passkeyToken: r.passkey_token, options: r.options, expiresIn: r.expires_in ?? 300 };
}

/**
 * The `factor` step: an authenticator code (`{ totp }`), a recovery code (`{ recoveryCode }`)
 * or a passkey answer (`{ passkeyToken, credential }`). SMS and email codes never count. Once
 * the factor is done the server sends the code to the new value (email, phone).
 */
export async function submitFactor(fox: FoxLoginFrontend, changeId: string, factor: StrongFactor): Promise<IdentifierChange> {
  return changeOf(await fox.authedAny<{ change: IdentifierChange }>("client.identifiers.changes.factor", factorBody(factor), { change_id: changeId }));
}

/**
 * Applies the change: with `code` (the one sent to the new email or phone) when the change has
 * a `new_code` step. The old value is quarantined, codes and links sent to it stop working, and
 * the old channel gets a notice with a dispute link. `409 identifier_taken` when another account
 * holds the value.
 */
export async function confirmIdentifierChange(fox: FoxLoginFrontend, changeId: string, input: { code?: string } = {}): Promise<{ user: User; identifiers: Identifier[] }> {
  const r = await fox.authedAny<{ user: User; identifiers: Identifier[] }>("client.identifiers.changes.confirm", input.code !== undefined ? { code: input.code } : {}, { change_id: changeId });
  if (r?.user) await fox.updateStoredUser(r.user);
  return r;
}

/** Sends the pending code of the change again (old or new value, whichever step is open). */
export async function resendIdentifierChangeCode(fox: FoxLoginFrontend, changeId: string): Promise<IdentifierChange> {
  return changeOf(await fox.authedAny<{ change: IdentifierChange }>("client.identifiers.changes.resend", undefined, { change_id: changeId }));
}

/** Drops an unfinished change. */
export async function cancelIdentifierChange(fox: FoxLoginFrontend, changeId: string): Promise<void> {
  await fox.authedAny<void>("client.identifiers.changes.cancel", undefined, { change_id: changeId });
}

/** Makes a verified extra value of a kind the primary one (what `User.email` / `phone` / `username` show). */
export async function makeIdentifierPrimary(fox: FoxLoginFrontend, identifierId: string): Promise<{ user?: User; identifiers: Identifier[] }> {
  const r = await fox.authedAny<{ user?: User; identifiers: Identifier[] }>("client.identifiers.primary", undefined, { identifier_id: identifierId });
  if (r?.user) await fox.updateStoredUser(r.user);
  return r;
}

/**
 * "This was not me": the token of the dispute link in the notice an old email or phone got
 * after a change. No sign-in needed. It freezes the account's identifier changes; the owner of
 * the account restores the old value with `restoreIdentifierDispute`. `region`: the account's
 * region when known (default: the signed-in account's, else the publishable key's).
 */
export async function disputeIdentifierChange(fox: FoxLoginFrontend, input: { token: string; region?: string }): Promise<{ status: string; dispute_id?: string; [k: string]: unknown }> {
  const host = input.region ? await fox.hostOf(input.region) : await fox.sessionHost();
  return fox.post("client.identifiers.dispute", { token: input.token }, host);
}

/**
 * Restores the old value after a dispute and unfreezes the account. Needs a sign-in and a
 * strong factor the account had before the disputed change.
 */
export async function restoreIdentifierDispute(fox: FoxLoginFrontend, disputeId: string, factor: StrongFactor): Promise<{ user: User; identifiers: Identifier[] }> {
  const r = await fox.authedAny<{ user: User; identifiers: Identifier[] }>("client.identifiers.disputes.restore", factorBody(factor), { dispute_id: disputeId });
  if (r?.user) await fox.updateStoredUser(r.user);
  return r;
}
