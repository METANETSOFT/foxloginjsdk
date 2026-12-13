// Invitations: look up and accept an invitation link.
import type { FoxLoginFrontend } from "./client.js";
import { FoxLoginError } from "./errors.js";
import type { SignInResult, InvitationInfo } from "./types.js";

/** What an invitation token (`fox_invitation` in the emailed link) stands for. Changes nothing. */
export async function lookupInvitation(fox: FoxLoginFrontend, input: { token: string }): Promise<InvitationInfo> {
  const { r } = await fox.postFollowingRegion<InvitationInfo>("client.invitations.lookup", { token: input.token }, await fox.hostOfToken(input.token, "fit"));
  return r;
}

/**
 * Accepts an invitation: creates the invited account and signs it in. `password` is needed
 * when the lookup says `password.required`; `name` and `profile` carry the fields the
 * invitation did not set.
 */
export async function acceptInvitation(fox: FoxLoginFrontend, input: { token: string; password?: string; name?: string; profile?: Record<string, unknown> }): Promise<SignInResult> {
  const first = await fox.hostOfToken(input.token, "fit");
  try {
    return await fox.completeSignIn("client.invitations.accept", input, first);
  } catch (e) {
    if (!(e instanceof FoxLoginError && e.code === "wrong_region" && typeof e.details.host === "string")) throw e;
    return fox.completeSignIn("client.invitations.accept", input, fox.hostOverrides[String(e.details.region ?? "").toUpperCase()] ?? e.details.host.replace(/\/$/, ""));
  }
}
