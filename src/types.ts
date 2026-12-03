export type Region = "EU" | "TR" | (string & {});

export interface User {
  id: string;
  region: Region;
  email: string;
  email_verified: boolean;
  name: string | null;
  country: string;
  status: "active" | "locked";
  labels: Record<string, string>;
  /** Values of the application's user fields (username, phone, custom fields…). */
  profile?: Record<string, unknown>;
  created_at: string;
  last_sign_in_at: string | null;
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
  labels: Record<string, string>;
  iat: number;
  exp: number;
}

/** Returned instead of a session when the user has two-factor authentication on. */
export interface MfaRequired {
  status: "mfa_required" | "mfa_setup_required";
  mfa_token: string;
}

/** Result of a sign-in step: the signed-in user, or a second factor to ask for. */
/**
 * - `signed_in`: done.
 * - `mfa_required`: ask for the 6-digit (or recovery) code, then `verifyMfa`.
 * - `mfa_setup_required`: the application requires 2FA and this user has none yet: show the
 *   QR from `setupTotp({ mfaToken })`, then `enableTotp({ code, mfaToken })` signs in.
 */
export type SignInResult = { status: "signed_in"; user: User } | { status: "mfa_required"; mfaToken: string } | { status: "mfa_setup_required"; mfaToken: string };

/** A new Google user must fill in the application's required fields (and maybe the country). */
export type GoogleProfileRequired = { status: "profile_required"; ticket: string; fields: string[]; country: string | null };
