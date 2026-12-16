// Compiled (never run) by `npm test`: the results and refusals added with the server catch-up
// narrow the way an application reads them.
import { FoxLogin, refusalOf } from "../../src/index.js";
import type { EmailCodeRequired, FoxRefusal, LinkRequired, SocialAccount, MagicLinkResult, OwnSession, RedirectResult, TwoFactorStatus, User } from "../../src/index.js";

export async function magic(fox: FoxLogin): Promise<string> {
  const r: MagicLinkResult = await fox.signInWithMagicLink({ token: "fxm_1", region: "tr" });
  if (r.status === "link_other_browser") return "enter the code";
  if (r.status === "signed_in") return r.user.id;
  if (r.status === "requirements") return r.requirementsToken;
  return r.mfaToken;
}

export async function back(fox: FoxLogin): Promise<string | null> {
  const r: RedirectResult | null = await fox.handleRedirect("https://a.example/cb");
  if (!r) return null;
  switch (r.status) {
    case "link_required": {
      const l: LinkRequired = r;
      await fox.sendLinkCode({ ticket: l.ticket, region: l.region });
      return (await fox.linkAccount({ ticket: l.ticket, region: l.region, code: "481902" })).status;
    }
    case "link_other_browser":
      return (await fox.signInWithMagicLinkCode({ email: "a@b.com", code: "482913" })).status;
    case "email_code_required": {
      const e: EmailCodeRequired = r;
      await fox.startSocialEmailCode({ ticket: e.ticket, region: e.region });
      return (await fox.finishSocialEmailCode({ ticket: e.ticket, code: "481902", region: e.region })).status;
    }
    case "social_link_ready": {
      const a: SocialAccount = await fox.finishSocialLink({ ticket: r.ticket, region: r.region });
      return a.provider;
    }
    case "country_required":
    case "profile_required":
      return r.ticket;
    case "signed_in":
      return r.user.email;
    case "requirements":
      return r.requirements.join(",");
    default:
      return r.mfaToken;
  }
}

export async function account(fox: FoxLogin): Promise<number> {
  const me: User = await fox.getProfile();
  const tf: TwoFactorStatus | undefined = me.two_factor;
  const sessions: OwnSession[] = await fox.listSessions();
  const current = sessions.find((s) => s.current);
  if (current) await fox.revokeSession({ id: current.id });
  const { revoked } = await fox.revokeOtherSessions();
  const { sessionsRevoked } = await fox.changePassword({ currentPassword: "a", newPassword: "b" });
  await fox.changePassword({ newPassword: "b" });
  await fox.stepUp({ code: "123456", factor: "sms" });
  await fox.stepUp({ password: "pw" });
  return revoked + sessionsRevoked + (tf?.passkeys ?? 0) + (me.has_password ? 1 : 0);
}

export function wait(e: unknown): number | null {
  const r: FoxRefusal | null = refusalOf(e);
  if (!r) return null;
  switch (r.code) {
    case "reauthentication_required":
      return r.secondFactor ? r.maxAgeSeconds : 0;
    case "mfa_locked":
    case "too_many_wrong_codes":
    case "sms_limit_reached":
      return r.retryAfter;
    case "sign_ups_paused":
    case "second_factor_not_passed":
    case "identifiers_frozen":
    case "link_stale":
      return null;
    case "strong_factor_required":
      return r.factors.length;
    case "requirements_pending":
      return r.requirements.length;
  }
}
