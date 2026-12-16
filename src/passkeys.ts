// Passkeys (WebAuthn): sign in, second step and management. Import only when the application uses passkeys.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import { passkeyOptionsForChange, submitFactor } from "./identifiers.js";
import { applyStepUp, type StepUpResponse } from "./mfa.js";
import type { User, Session, SignInResult, Passkey, PasskeyChallenge, IdentifierChange, StepUpResult } from "./types.js";

function unsupportedPasskeys(): FoxLoginError {
  return new FoxLoginError({ status: 0, code: "passkeys_unsupported", message: "This browser does not support passkeys (WebAuthn).", retryable: false });
}

type WebAuthnJson = { parseCreationOptionsFromJSON?: (o: unknown) => unknown; parseRequestOptionsFromJSON?: (o: unknown) => unknown };

/** Runs the browser's passkey prompt and returns the answer as JSON. */
async function webauthn(kind: "create" | "get", options: { publicKey: Record<string, unknown> }): Promise<Record<string, unknown>> {
  const pkc = (globalThis as { PublicKeyCredential?: WebAuthnJson }).PublicKeyCredential;
  const creds = (globalThis as { navigator?: { credentials?: { create(o: unknown): Promise<unknown>; get(o: unknown): Promise<unknown> } } }).navigator?.credentials;
  const parse = kind === "create" ? pkc?.parseCreationOptionsFromJSON : pkc?.parseRequestOptionsFromJSON;
  if (!pkc || !creds || !parse) throw unsupportedPasskeys();
  const publicKey = parse.call(pkc, options.publicKey);
  let cred: unknown;
  try {
    cred = kind === "create" ? await creds.create({ publicKey }) : await creds.get({ publicKey });
  } catch (cause) {
    // SecurityError: the application's passkeys.rp_id / origins do not match this page. Not a cancel.
    if ((cause as { name?: string } | null)?.name === "SecurityError") {
      throw new FoxLoginError({ status: 0, code: "passkey_origin_mismatch", message: `This page's origin cannot use the application's passkey domain (passkeys.rp_id / origins in the dashboard): ${cause instanceof Error ? cause.message : String(cause)}`, retryable: false });
    }
    throw new FoxLoginError({ status: 0, code: "passkey_cancelled", message: `The passkey prompt did not finish: ${cause instanceof Error ? cause.message : String(cause)}`, retryable: true });
  }
  const c = cred as { toJSON?: () => Record<string, unknown> } | null;
  if (!c?.toJSON) throw unsupportedPasskeys();
  return c.toJSON();
}

function challenge(r: { passkey_token: string; options: { publicKey: Record<string, unknown> }; expires_in: number }): PasskeyChallenge {
  return { passkeyToken: r.passkey_token, options: r.options, expiresIn: r.expires_in };
}

/** Passkeys, low level: starts adding a passkey for the signed-in user. */
export async function startPasskeyRegistration(fox: FoxLoginFrontend): Promise<PasskeyChallenge> {
  return challenge(await fox.authed("client.passkeys.register.start"));
}

/** Passkeys, low level: stores the passkey the browser made (`credential.toJSON()`). */
export function finishPasskeyRegistration(fox: FoxLoginFrontend, input: { passkeyToken: string; credential: Record<string, unknown>; name?: string }): Promise<Passkey> {
  return fox.authed<Passkey>("client.passkeys.register.finish", { passkey_token: input.passkeyToken, credential: input.credential, ...(input.name ? { name: input.name } : {}) });
}

/**
 * Browser: adds a passkey for the signed-in user (shows the browser's passkey prompt).
 * `name` is what the user calls it, e.g. "MacBook". Throws `passkeys_unsupported` where the
 * browser has no WebAuthn and `passkey_cancelled` when the user closes the prompt.
 */
export async function registerPasskey(fox: FoxLoginFrontend, input: { name?: string } = {}): Promise<Passkey> {
  const c = await startPasskeyRegistration(fox);
  return finishPasskeyRegistration(fox, { passkeyToken: c.passkeyToken, credential: await webauthn("create", c.options), name: input.name });
}

/** The signed-in user's passkeys, oldest first. */
export async function listPasskeys(fox: FoxLoginFrontend): Promise<Passkey[]> {
  return (await fox.authed<{ data: Passkey[] }>("client.passkeys.list")).data;
}

export function renamePasskey(fox: FoxLoginFrontend, input: { id: string; name: string }): Promise<Passkey> {
  return fox.authed<Passkey>("client.passkeys.update", { name: input.name }, { passkey_id: input.id });
}

/** Removes a passkey of the signed-in user; it stops working at once. */
export function deletePasskey(fox: FoxLoginFrontend, input: { id: string }): Promise<void> {
  return fox.authed<void>("client.passkeys.delete", undefined, { passkey_id: input.id });
}

/** Passkeys, low level: starts a sign-in without an email (the browser lists the passkeys). */
export async function startPasskeySignIn(fox: FoxLoginFrontend): Promise<PasskeyChallenge> {
  return challenge(await fox.post("client.sign_in.passkey", undefined));
}

/** Passkeys, low level: signs in with the browser's answer. A passkey is a complete sign-in. */
export function finishPasskeySignIn(fox: FoxLoginFrontend, input: { passkeyToken: string; credential: Record<string, unknown> }): Promise<SignInResult> {
  return fox.completeSignIn("client.sign_in.passkey.verify", { passkey_token: input.passkeyToken, credential: input.credential });
}

/** Browser: signs in with a passkey; no email or password is typed. */
export async function signInWithPasskey(fox: FoxLoginFrontend): Promise<SignInResult> {
  const c = await startPasskeySignIn(fox);
  return finishPasskeySignIn(fox, { passkeyToken: c.passkeyToken, credential: await webauthn("get", c.options) });
}

/** Passkeys, low level: starts the second step for an `mfa_required` whose factors have `passkey`. */
export async function startPasskeyMfa(fox: FoxLoginFrontend, input: { mfaToken: string }): Promise<PasskeyChallenge> {
  return challenge(await fox.post("client.sign_in.mfa.passkey", { mfa_token: input.mfaToken }, fox.mfaHosts.get(input.mfaToken) ?? (await fox.entryHost())));
}

/** Passkeys, low level: finishes the second step with the browser's answer. */
export async function finishPasskeyMfa(fox: FoxLoginFrontend, input: { mfaToken: string; passkeyToken: string; credential: Record<string, unknown> }): Promise<User> {
  const host = fox.mfaHosts.get(input.mfaToken) ?? (await fox.entryHost());
  const s = await fox.post<Session>("client.sign_in.mfa.passkey.verify", { mfa_token: input.mfaToken, passkey_token: input.passkeyToken, credential: input.credential }, host);
  fox.mfaHosts.delete(input.mfaToken);
  await fox.save(s.user, s, host);
  return s.user;
}

/** Browser: the second sign-in step with a passkey instead of a code. */
export async function verifyMfaWithPasskey(fox: FoxLoginFrontend, input: { mfaToken: string }): Promise<User> {
  const c = await startPasskeyMfa(fox, input);
  return finishPasskeyMfa(fox, { mfaToken: input.mfaToken, passkeyToken: c.passkeyToken, credential: await webauthn("get", c.options) });
}

/**
 * Browser: the `factor` step of an identifier change with a passkey (shows the browser's
 * passkey prompt). Same as `passkeyOptionsForChange` + `submitFactor` from
 * `foxlogin/frontend/identifiers`.
 */
export async function verifyIdentifierChangeWithPasskey(fox: FoxLoginFrontend, changeId: string): Promise<IdentifierChange> {
  const c = await passkeyOptionsForChange(fox, changeId);
  return submitFactor(fox, changeId, { passkeyToken: c.passkeyToken, credential: await webauthn("get", c.options) });
}

/** Passkeys, low level: starts a step-up with a passkey for the signed-in user (`POST /v1/client/step_up/passkey`). Throws `no_passkey` when the user has none. */
export async function startPasskeyStepUp(fox: FoxLoginFrontend): Promise<PasskeyChallenge> {
  return challenge(await fox.authed("client.step_up.passkey"));
}

/** Passkeys, low level: finishes the step-up with the browser's answer; the session gets a fresh access token, as with `stepUp`. */
export async function finishPasskeyStepUp(fox: FoxLoginFrontend, input: { passkeyToken: string; credential: Record<string, unknown> }): Promise<StepUpResult> {
  return applyStepUp(fox, await fox.authed<StepUpResponse>("client.step_up.passkey.verify", { passkey_token: input.passkeyToken, credential: input.credential }));
}

/**
 * Browser: confirms it is still the user with a passkey (shows the browser's passkey prompt),
 * like `stepUp` with a code. A passkey is a second factor: afterwards `mfa` is true and the
 * user can, for example, change their password (`changePassword`).
 */
export async function stepUpWithPasskey(fox: FoxLoginFrontend): Promise<StepUpResult> {
  const c = await startPasskeyStepUp(fox);
  return finishPasskeyStepUp(fox, { passkeyToken: c.passkeyToken, credential: await webauthn("get", c.options) });
}
