export type Region = "EU" | "TR" | (string & {});

export interface User {
  id: string;
  region: Region;
  email: string;
  email_verified: boolean;
  name: string | null;
  country: string;
  status: "active" | "locked";
  /** Each value is a string or a list of strings. */
  labels: Labels;
  /** Values of the application's user fields (username, phone, custom fields…). */
  profile?: Record<string, unknown>;
  created_at: string;
  last_sign_in_at: string | null;
  /** Whether the account has a password. Only on `getProfile` and `updateProfile`. */
  has_password?: boolean;
  /** The account's two-factor status. Only on `getProfile` and `updateProfile`. */
  two_factor?: TwoFactorStatus;
}

/** Two-factor status of the signed-in user's account and of the session that asked. */
export interface TwoFactorStatus {
  /** The account has at least one second factor. */
  enabled: boolean;
  /** The factors the account has, of `totp`, `sms`, `email`, `passkey`. */
  factors: MfaFactor[];
  totp: boolean;
  sms: boolean;
  /** Email codes to the verified address are a second step (older servers leave it out). */
  email?: boolean;
  /** How many passkeys the account has. */
  passkeys: number;
  /** The application requires two-factor authentication. */
  required: boolean;
  /** This session passed a second factor. */
  passed: boolean;
}

/** A session of the signed-in user (`listSessions`). Never carries a token. */
export interface OwnSession {
  id: string;
  /** `true` for the session that made the call. */
  current: boolean;
  /** How the session was opened: `password`, `email_code`, `google`, `passkey`, … */
  method: string | null;
  ip: string | null;
  user_agent: string | null;
  created_at: string;
  /** When the session last got a new access token. */
  last_active_at: string | null;
  expires_at: string;
}

export interface TokenPair {
  session_id: string;
  access_token: string;
  refresh_token: string;
  token_type: "Bearer";
  expires_in: number;
}

export interface Session extends TokenPair {
  user: User;
}

export interface SessionClaims {
  iss: string;
  sub: string;
  rgn: Region;
  app: string;
  sid: string;
  /** Each value is a string or a list of strings. */
  labels: Labels;
  iat: number;
  exp: number;
  /**
   * How the user authenticated in this session: `pwd`, `otp`, `sms`, `google`, `passkey`,
   * `totp`, `recovery`, and `mfa` (always last) when a second factor was passed. Missing in
   * tokens issued before the server sent it.
   */
  amr?: string[];
  /** When the user last authenticated (Unix seconds): the sign-in or the last `stepUp`. */
  auth_time?: number;
  /** `true` when a second factor was passed in this session. Missing means `false`. */
  mfa?: boolean;
  /** When the second factor was last passed (Unix seconds). Only with `mfa: true`. */
  mfa_time?: number;
  /** Only when the application turns `token.email_claims` on. */
  email?: string;
  /** Only when the application turns `token.email_claims` on. */
  email_verified?: boolean;
}

/** Returned instead of a session when the user has two-factor authentication on. */
export interface MfaRequired {
  status: "mfa_required" | "mfa_setup_required";
  mfa_token: string;
  /** The second steps the user can take (`mfa_required`) or set up (`mfa_setup_required`). */
  factors?: MfaFactor[];
}

/** A second sign-in step. */
export type MfaFactor = "totp" | "sms" | "email" | "passkey" | (string & {});

/** Result of a sign-in step: the signed-in user, or a second factor to ask for. */
/**
 * - `signed_in`: done.
 * - `mfa_required`: ask for the 6-digit (or recovery) code, then `verifyMfa`.
 * - `mfa_setup_required`: the application requires 2FA and this user has none yet: show the
 *   QR from `setupTotp({ mfaToken })`, then `enableTotp({ code, mfaToken })` signs in.
 *
 * `factors` (when the server sends it) lists the second steps: `totp` (`verifyMfa`), `sms`
 * (`sendMfaSmsCode`, then `verifyMfa` with `factor: "sms"`), `email` (`sendMfaEmailCode`, then
 * `verifyMfa` with `factor: "email"`; only after a password or SMS first step), `passkey`
 * (`verifyMfaWithPasskey`).
 */
export type SignInResult =
  | { status: "signed_in"; user: User }
  | { status: "mfa_required"; mfaToken: string; factors?: MfaFactor[] }
  | { status: "mfa_setup_required"; mfaToken: string; factors?: MfaFactor[] };

/**
 * A social sign-in whose email address belongs to an existing account that the provider
 * account is not linked to. Nobody is signed in. Finish with `linkAccount`: with the code
 * `sendLinkCode` mails to that account, or with a session of that account.
 */
export type LinkRequired = { status: "link_required"; ticket: string; region: string | null };

/**
 * `link_other_browser`: the magic link is good, but this browser did not ask for it. The link
 * stays usable. Tell the user to open it in the browser where they asked, or to type the
 * six-digit code from the same email there (`signInWithMagicLinkCode`).
 */
export type MagicLinkResult = SignInResult | { status: "link_other_browser" };

/** What `handleRedirect` resolves to for a Fox Login return. */
export type RedirectResult = MagicLinkResult | LinkRequired | { status: "country_required"; ticket: string } | GoogleProfileRequired;

/** A new Google user must fill in the application's required fields (and maybe the country). */
export type GoogleProfileRequired = { status: "profile_required"; ticket: string; fields: string[]; country: string | null };

/** A passkey (WebAuthn credential) of a user. Never carries key material. */
export interface Passkey {
  id: string;
  name: string;
  /** `true` when the passkey's provider syncs it to the user's other devices. */
  backed_up: boolean;
  created_at: string;
  last_used_at: string | null;
}

/** The start of a passkey ceremony: hand `options.publicKey` to `navigator.credentials`. */
export interface PasskeyChallenge {
  /** Send it back with the browser's answer. Works once, for 5 minutes. */
  passkeyToken: string;
  /** `{ publicKey: … }` in the JSON form `PublicKeyCredential.parse…OptionsFromJSON` expects. */
  options: { publicKey: Record<string, unknown> };
  expiresIn: number;
}

/**
 * Labels of a user, an invitation or a session token: each value is a string or a list of
 * strings (a label group with `selection: multiple` holds a list).
 */
export type Labels = Record<string, string | string[]>;

/** What an invitation token stands for (`lookupInvitation`). */
export interface InvitationInfo {
  status: "pending";
  application: { id: string; name: string };
  email: string;
  country: string;
  name: string | null;
  profile: Record<string, unknown>;
  inviter_name: string | null;
  labels: Labels;
  redirect_url: string | null;
  expires_at: string;
  /** `allowed`: password sign-in is on. `required`: the account needs a password. */
  password: { allowed: boolean; required: boolean };
  user_fields: { fields: Record<string, { mode: "off" | "optional" | "required"; editable: boolean }>; custom: unknown[] };
}

/** An invitation for a person to become a user of an application (Management API). */
export interface UserInvitation {
  id: string;
  region: Region;
  email: string;
  country: string;
  name: string | null;
  labels: Labels;
  profile: Record<string, unknown>;
  redirect_url: string | null;
  inviter_name: string | null;
  invited_by: string | null;
  status: "pending" | "accepted" | "revoked" | "expired";
  created_at: string;
  expires_at: string;
  sent_at: string | null;
  send_count: number;
  accepted_at: string | null;
  revoked_at: string | null;
  user_id: string | null;
}

export type SocialProvider = "google" | "microsoft" | "github" | "apple";

/** A social login provider of an application (Management API). Secrets are never returned. */
export interface Provider {
  provider: SocialProvider;
  enabled: boolean;
  mode: "platform" | "custom";
  client_id: string | null;
  secret_set: boolean;
  team_id?: string | null;
  key_id?: string | null;
  status: "ready" | "not_configured";
  redirect_url: string | null;
  shown_name: string | null;
}

/** The result of `stepUp`: the facts the fresh access token carries. */
export interface StepUpResult {
  authTime: number;
  amr: string[];
  mfa: boolean;
}
