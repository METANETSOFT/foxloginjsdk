// FoxLogin: the frontend client with every feature (the API of `import { FoxLogin } from "foxlogin"`).
// For a smaller bundle import FoxLoginFrontend from "foxlogin/frontend" and only the feature modules you use.
import { FoxLoginFrontend } from "./client.js";
import * as mfa from "./mfa.js";
import * as sms from "./sms.js";
import * as social from "./social.js";
import * as magic_link from "./magic-link.js";
import * as passkeys from "./passkeys.js";
import * as hosted from "./hosted.js";
import * as invitations from "./invitations.js";
import * as identifiers from "./identifiers.js";
import * as profile_phone from "./profile-phone.js";
import type { HostedPage } from "./client.js";
import type { User, SignInResult, Passkey, PasskeyChallenge, InvitationInfo, SocialProvider, StepUpResult, LinkRequired, EmailCodeRequired, SocialAccount, SocialLinkStart, NativeProvider, MagicLinkResult, RedirectResult, Identifier, IdentifierChange, IdentifierKind, IdentifierList, StrongFactor } from "./types.js";

export class FoxLogin extends FoxLoginFrontend {
  /**
   * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
   * For the signed-in user, or with `mfaToken` from `mfa_setup_required` during a sign-in in an
   * application that requires 2FA. Not active until `enableTotp`.
   */
  setupTotp(input: { mfaToken?: string } = {}): Promise<{ secret: string; otpauthUrl: string }> {
    return mfa.setupTotp(this, input);
  }

  /**
   * Turns 2FA on with the first code from the authenticator app. Returns the one-time recovery
   * codes (empty when the application turned them off) — show them once. With `mfaToken` the
   * waiting sign-in finishes too and `user` is the signed-in user.
   */
  enableTotp(input: { code: string; mfaToken?: string }): Promise<{ recoveryCodes: string[]; user: User | null }> {
    return mfa.enableTotp(this, input);
  }

  /** Turns 2FA off for the signed-in user; needs a current code (or a recovery code). */
  disableTotp(input: { code: string }): Promise<void> {
    return mfa.disableTotp(this, input);
  }

  /** Second step by SMS, part 1: sends the code to the user's enrolled phone; then `verifyMfa` with `factor: "sms"`. */
  sendMfaSmsCode(input: { mfaToken: string }): Promise<{ status: "code_sent" }> {
    return mfa.sendMfaSmsCode(this, input);
  }

  /**
   * Starts enrolling a phone as a second factor: sends it a code. For the signed-in user, or
   * with `mfaToken` from `mfa_setup_required`. Not a factor until `enableSmsMfa`.
   */
  setupSmsMfa(input: { phone: string; mfaToken?: string }): Promise<{ status: "code_sent" }> {
    return mfa.setupSmsMfa(this, input);
  }

  /**
   * Confirms the phone with the code. `phone` comes back with the middle hidden. With
   * `mfaToken` the waiting sign-in finishes too and `user` is the signed-in user.
   */
  enableSmsMfa(input: { code: string; mfaToken?: string }): Promise<{ factor: "sms"; phone: string; user: User | null }> {
    return mfa.enableSmsMfa(this, input);
  }

  /** Sends a code to the signed-in user's enrolled phone, before `removeSmsMfa`. */
  sendSmsMfaCode(): Promise<{ status: "code_sent" }> {
    return mfa.sendSmsMfaCode(this);
  }

  /**
   * Sends a code to the signed-in user's second-factor phone for `stepUp({ code, factor:
   * "sms" })`. (During a sign-in, before there is a session, it is `sendMfaSmsCode`.) The
   * server limits it: `rate_limited`, `sms_limit_reached`, `mfa_locked` (see `refusalOf`).
   */
  sendStepUpSmsCode(): Promise<{ status: "code_sent" }> {
    return mfa.sendStepUpSmsCode(this);
  }

  /** Removes the phone as a second factor; needs a code from `sendSmsMfaCode`. */
  removeSmsMfa(input: { code: string }): Promise<void> {
    return mfa.removeSmsMfa(this, input);
  }

  /**
   * Second step by email, part 1: sends a code to the user's verified address; then
   * `verifyMfa` with `factor: "email"`. Offered (in `factors`) only after a first step that did
   * not prove the mailbox (a password or an SMS code).
   */
  sendMfaEmailCode(input: { mfaToken: string }): Promise<{ status: "code_sent" }> {
    return mfa.sendMfaEmailCode(this, input);
  }

  /**
   * Starts turning on email codes as a second factor: sends a code to the account's verified
   * address. For the signed-in user, or with `mfaToken` from `mfa_setup_required`. Not a
   * factor until `enableEmailMfa`.
   */
  setupEmailMfa(input: { mfaToken?: string } = {}): Promise<{ status: "code_sent" }> {
    return mfa.setupEmailMfa(this, input);
  }

  /** Confirms with the emailed code. With `mfaToken` the waiting sign-in finishes too and `user` is the signed-in user. */
  enableEmailMfa(input: { code: string; mfaToken?: string }): Promise<{ factor: "email"; user: User | null }> {
    return mfa.enableEmailMfa(this, input);
  }

  /** Sends a code to the signed-in user's address, before `removeEmailMfa` or for `stepUp({ code, factor: "email" })`. */
  sendEmailMfaCode(): Promise<{ status: "code_sent" }> {
    return mfa.sendEmailMfaCode(this);
  }

  /** Turns email codes off as a second factor; needs a code from `sendEmailMfaCode`. */
  removeEmailMfa(input: { code: string }): Promise<void> {
    return mfa.removeEmailMfa(this, input);
  }

  /**
   * Confirms it is still the user before a sensitive action: send exactly one of `password`
   * and `code` (a current authenticator code or a recovery code, or, with `factor: "sms"`, the
   * code `sendStepUpSmsCode` sent, or, with `factor: "email"`, the code `sendEmailMfaCode` sent;
   * `factor: "recovery_code"` for a recovery code). A passkey: `stepUpWithPasskey()`.
   * `factor` is sent only when given. The session gets a fresh access token whose
   * `auth_time` is now (a code also sets `mfa` and `mfa_time`); `getToken()` returns it and
   * your backend checks those claims. The refresh token does not change.
   */
  stepUp(input: { password: string } | { code: string; factor?: "totp" | "recovery_code" | "sms" | "email" }): Promise<StepUpResult> {
    return mfa.stepUp(this, input);
  }

  /**
   * SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
   * format, e.g. "+905321234567"). Always resolves to `{status: "code_sent"}`, also when no
   * account has the number. Needs SMS sign-in turned on for the application.
   */
  sendSmsCode(input: { phone: string }): Promise<{ status: "code_sent" }> {
    return sms.sendSmsCode(this, input);
  }

  /** SMS sign-in, step 2: the code from the SMS signs the user in (or asks for 2FA). */
  signInWithSms(input: { phone: string; code: string }): Promise<SignInResult> {
    return sms.signInWithSms(this, input);
  }

  /**
   * The URL that starts Google sign-in. `redirectUri` must be one of the application's
   * redirect URLs. Fox Login picks the Google app itself (its own, or the application's own
   * when set up in the dashboard), so this URL is the same in both modes.
   *
   * PKCE (fox-operations#3966): `codeChallenge` (from `createPkce`) is required; use
   * `signInWithGoogle` instead unless you manage the verifier yourself.
   */
  googleSignInUrl(input: { redirectUri: string; state: string; codeChallenge: string; country?: string }): string {
    return social.googleSignInUrl(this, input);
  }

  /**
   * Browser: sends the user to Google. A random `state` and a fresh PKCE pair are kept in
   * sessionStorage and checked/sent by `handleRedirect` when the browser comes back to
   * `redirectUri`.
   */
  signInWithGoogle(input: { redirectUri: string; country?: string }): Promise<void> {
    return social.signInWithGoogle(this, input);
  }

  /**
   * The URL that starts sign-in with Google, Microsoft, GitHub or Apple. The provider must be
   * on for the application; `redirectUri` must be one of its redirect URLs. The browser comes
   * back the same way for every provider: handle it with `handleRedirect`.
   *
   * PKCE (fox-operations#3966): `codeChallenge` (from `createPkce`) is required; use
   * `signInWithProvider` instead unless you manage the verifier yourself.
   */
  oauthSignInUrl(input: { provider: SocialProvider; redirectUri: string; state: string; codeChallenge: string; country?: string }): string {
    return social.oauthSignInUrl(this, input);
  }

  /**
   * Browser: sends the user to the provider. A random `state` and a fresh PKCE pair are
   * kept in sessionStorage and checked/sent by `handleRedirect` when the browser comes
   * back to `redirectUri`.
   */
  signInWithProvider(input: { provider: SocialProvider; redirectUri: string; country?: string }): Promise<void> {
    return social.signInWithProvider(this, input);
  }

  /**
   * `link_required`, way 1, step 1: emails a six-digit code to the address of the existing
   * account (never to one you send). `region` is the one that came with the ticket.
   */
  sendLinkCode(input: { ticket: string; region?: string | null }): Promise<{ status: "code_sent" }> {
    return social.sendLinkCode(this, input);
  }

  /**
   * Finishes `link_required`: links the provider account to the existing account and signs
   * in. The proof that the account is the person's own is `code` (from `sendLinkCode`), or,
   * without a code, the session this client is signed in with (`signed_out` when there is
   * none; `not_this_account` when it belongs to another user). A wrong code (`invalid_code`)
   * leaves the ticket usable.
   */
  linkAccount(input: { ticket: string; region?: string | null; code?: string }): Promise<SignInResult> {
    return social.linkAccount(this, input);
  }

  /**
   * Call on the page a social sign-in (Google, Microsoft, GitHub, Apple) or a magic link
   * returns to (with its URL, by default `location.href`).
   * Resolves to `null` when the URL is not a Fox Login return; otherwise signs in
   * (`signed_in` / `mfa_required` / `mfa_setup_required`), or, for a new user, asks first:
   * `country_required` (the country) or `profile_required` (the application's required fields
   * in `fields`, plus the country when `country` is null). Then call `completeGoogleSignUp`.
   * `link_required`: the address belongs to an existing account; finish with `linkAccount`.
   * `email_code_required`: finish with `startSocialEmailCode` / `finishSocialEmailCode`.
   * `social_link_ready`: the return of `startSocialLink`; finish with `finishSocialLink`.
   * `link_other_browser`: a magic link opened in a browser that did not ask for it.
   * Throws `FoxLoginError` with the code from `fox_error` when the sign-in did not finish.
   */
  handleRedirect(url: string = globalThis.location?.href ?? ""): Promise<RedirectResult | null> {
    // A magic link may be opened in another browser than the one that asked for it: no state.
    if (new URL(url).searchParams.has("fox_magic")) return magic_link.handleMagicLinkRedirect(this, url);
    return social.handleRedirect(this, url);
  }

  /**
   * New Google user: creates the account and signs in. `country` is needed unless the redirect
   * carried one; `profile` holds the required fields from `profile_required` (and optional
   * ones). Field errors (`missing_field`, `invalid_field`, `field_taken`) can be fixed and sent
   * again with the same ticket. `link_required` when the address belongs to an existing
   * account after all.
   */
  completeGoogleSignUp(input: { ticket: string; country?: string; profile?: Record<string, unknown> }): Promise<SignInResult | LinkRequired> {
    return social.completeGoogleSignUp(this, input);
  }

  /**
   * Signs in with an ID token the app already has (Google One Tap or the Sign in with Google
   * button on the web, Credential Manager on Android, Sign in with Apple), requested with
   * `nonce.hashed` from `createNativeNonce`; pass `nonce.raw` here. `country_required`: ask
   * for the country, then `completeGoogleSignUp`. `link_required`: finish with `linkAccount`.
   */
  signInWithIdToken(input: { provider: NativeProvider; idToken: string; nonce: string; country?: string; profile?: Record<string, unknown>; name?: string }): Promise<SignInResult | LinkRequired | EmailCodeRequired | { status: "country_required"; ticket: string }> {
    return social.signInWithIdToken(this, input);
  }

  /**
   * `email_code_required`, step 1: emails a six-digit code to the address the provider gave
   * (masked in `email`). `region` is the one that came with the ticket.
   */
  startSocialEmailCode(input: { ticket: string; region?: string | null }): Promise<{ status: "code_sent"; email: string }> {
    return social.startSocialEmailCode(this, input);
  }

  /**
   * Finishes `email_code_required` with the code: signs in (an existing account with the
   * address is linked at once), or `country_required` (finish with `completeGoogleSignUp`)
   * or `link_required` (finish with `linkAccount`).
   */
  finishSocialEmailCode(input: { ticket: string; code: string; country?: string; region?: string | null }): Promise<SignInResult | LinkRequired | { status: "country_required"; ticket: string }> {
    return social.finishSocialEmailCode(this, input);
  }

  /** The social accounts linked to the signed-in user. */
  listSocialAccounts(): Promise<SocialAccount[]> {
    return social.listSocialAccounts(this);
  }

  /**
   * Starts linking a social account to the signed-in user: send the browser to `url`; it comes
   * back with `social_link_ready` from `handleRedirect`. Needs fresh proof
   * (`reauthentication_required`: call `stepUp`, then repeat).
   */
  startSocialLink(input: { provider: SocialProvider; redirectUri: string; state?: string }): Promise<SocialLinkStart> {
    return social.startSocialLink(this, input);
  }

  /** Finishes `social_link_ready` with this session; resolves to the linked account. */
  finishSocialLink(input: { ticket: string; region?: string | null }): Promise<SocialAccount> {
    return social.finishSocialLink(this, input);
  }

  /** Links a Google or Apple account to the signed-in user with an ID token the app already has. */
  linkSocialNative(input: { provider: NativeProvider; idToken: string; nonce: string }): Promise<SocialAccount> {
    return social.linkSocialNative(this, input);
  }

  /** Unlinks the signed-in user's account of `provider` (`last_sign_in_method` when it is the only way in). */
  unlinkSocialAccount(input: { provider: SocialProvider | (string & {}) }): Promise<void> {
    return social.unlinkSocialAccount(this, input);
  }

  /**
   * Emails a sign-in link to `redirectUri` (one of the application's redirect URLs) with
   * `fox_magic` and `fox_region` added. Always resolves to `{status: "link_sent"}`. The link
   * works once, for 15 minutes, and only in the browser that asked: the SDK makes a PKCE
   * verifier (S256), keeps it (`localStorage` on a page, so the tab the email opens finds it)
   * and sends its challenge. `handleRedirect` on that page signs in. Asking again keeps the
   * verifier, so an earlier link still works. The email also carries a six-digit code for
   * `signInWithMagicLinkCode`.
   *
   * `codeChallenge`: for an application that keeps the verifier itself (see `createPkce`);
   * the SDK then stores nothing and the verifier is passed to the sign-in call.
   */
  sendMagicLink(input: { email: string; redirectUri: string; codeChallenge?: string }): Promise<{ status: "link_sent" }> {
    return magic_link.sendMagicLink(this, input);
  }

  /**
   * Signs in with the `fox_magic` token of a magic link, at the region `fox_region` names,
   * with the verifier `sendMagicLink` kept (or `codeVerifier`). In a browser that did not ask
   * for the link it resolves to `{status: "link_other_browser"}`: nobody is signed in and the
   * link stays usable.
   */
  signInWithMagicLink(input: { token: string; region?: string | null; codeVerifier?: string }): Promise<MagicLinkResult> {
    return magic_link.signInWithMagicLink(this, input);
  }

  /**
   * Magic link opened on another device: the six-digit code from the same email, typed into
   * the browser that asked, signs that browser in. Throws `magic_link_not_started` (nothing is
   * sent) when this browser has no live verifier, `invalid_code` for a wrong code and
   * `too_many_wrong_codes` (wait `retryAfter` seconds; the link itself keeps working).
   */
  signInWithMagicLinkCode(input: { email: string; code: string; codeVerifier?: string }): Promise<SignInResult> {
    return magic_link.signInWithMagicLinkCode(this, input);
  }

  /** Passkeys, low level: starts adding a passkey for the signed-in user. */
  startPasskeyRegistration(): Promise<PasskeyChallenge> {
    return passkeys.startPasskeyRegistration(this);
  }

  /** Passkeys, low level: stores the passkey the browser made (`credential.toJSON()`). */
  finishPasskeyRegistration(input: { passkeyToken: string; credential: Record<string, unknown>; name?: string }): Promise<Passkey> {
    return passkeys.finishPasskeyRegistration(this, input);
  }

  /**
   * Browser: adds a passkey for the signed-in user (shows the browser's passkey prompt).
   * `name` is what the user calls it, e.g. "MacBook". Throws `passkeys_unsupported` where the
   * browser has no WebAuthn and `passkey_cancelled` when the user closes the prompt.
   */
  registerPasskey(input: { name?: string } = {}): Promise<Passkey> {
    return passkeys.registerPasskey(this, input);
  }

  /** The signed-in user's passkeys, oldest first. */
  listPasskeys(): Promise<Passkey[]> {
    return passkeys.listPasskeys(this);
  }

  renamePasskey(input: { id: string; name: string }): Promise<Passkey> {
    return passkeys.renamePasskey(this, input);
  }

  /** Removes a passkey of the signed-in user; it stops working at once. */
  deletePasskey(input: { id: string }): Promise<void> {
    return passkeys.deletePasskey(this, input);
  }

  /** Passkeys, low level: starts a sign-in without an email (the browser lists the passkeys). */
  startPasskeySignIn(): Promise<PasskeyChallenge> {
    return passkeys.startPasskeySignIn(this);
  }

  /** Passkeys, low level: signs in with the browser's answer. A passkey is a complete sign-in. */
  finishPasskeySignIn(input: { passkeyToken: string; credential: Record<string, unknown> }): Promise<SignInResult> {
    return passkeys.finishPasskeySignIn(this, input);
  }

  /** Browser: signs in with a passkey; no email or password is typed. */
  signInWithPasskey(): Promise<SignInResult> {
    return passkeys.signInWithPasskey(this);
  }

  /** Passkeys, low level: starts the second step for an `mfa_required` whose factors have `passkey`. */
  startPasskeyMfa(input: { mfaToken: string }): Promise<PasskeyChallenge> {
    return passkeys.startPasskeyMfa(this, input);
  }

  /** Passkeys, low level: finishes the second step with the browser's answer. */
  finishPasskeyMfa(input: { mfaToken: string; passkeyToken: string; credential: Record<string, unknown> }): Promise<User> {
    return passkeys.finishPasskeyMfa(this, input);
  }

  /** Browser: the second sign-in step with a passkey instead of a code. */
  verifyMfaWithPasskey(input: { mfaToken: string }): Promise<User> {
    return passkeys.verifyMfaWithPasskey(this, input);
  }

  /** Passkeys, low level: starts a step-up with a passkey (`no_passkey` when the user has none). */
  startPasskeyStepUp(): Promise<PasskeyChallenge> {
    return passkeys.startPasskeyStepUp(this);
  }

  /** Passkeys, low level: finishes the step-up with the browser's answer; the session gets a fresh access token. */
  finishPasskeyStepUp(input: { passkeyToken: string; credential: Record<string, unknown> }): Promise<StepUpResult> {
    return passkeys.finishPasskeyStepUp(this, input);
  }

  /** Browser: confirms it is still the user with a passkey, like `stepUp` with a code (sets `mfa`). */
  stepUpWithPasskey(): Promise<StepUpResult> {
    return passkeys.stepUpWithPasskey(this);
  }

  /**
   * The URL of a hosted page (the sign-in pages Fox Login serves for the application).
   * `state` is a random value you keep and compare on return; `codeChallenge` comes from
   * `createPkce()`. `redirectUri` must be one of the application's redirect URLs.
   */
  hostedSignInUrl(input: { redirectUri: string; state: string; codeChallenge: string; locale?: "en" | "tr" | "de"; page?: HostedPage }): string {
    return hosted.hostedSignInUrl(this, input);
  }

  /**
   * Browser: sends the user to the hosted sign-in (or sign-up) page. The state and the PKCE
   * verifier are kept in sessionStorage for `handleHostedRedirect`.
   */
  signInWithHostedPage(input: { redirectUri: string; locale?: "en" | "tr" | "de"; page?: HostedPage }): Promise<void> {
    return hosted.signInWithHostedPage(this, input);
  }

  /**
   * Call on the page a hosted page returns to. Resolves to `null` when the URL carries no
   * `code`; otherwise compares `state` with the one kept by `signInWithHostedPage` (a mismatch
   * or a missing one throws `invalid_state` and nothing is sent) and exchanges the code.
   */
  handleHostedRedirect(url: string = globalThis.location?.href ?? ""): Promise<SignInResult | null> {
    return hosted.handleHostedRedirect(this, url);
  }

  /**
   * Exchanges the one-time `code` of a hosted page for the session, at the host of the
   * `fox_region` that came with it. Compare `state` yourself first. A refusal is
   * `invalid_grant` (`details.reason`); send the user to the hosted page again.
   */
  exchangeHostedCode(input: { code: string; codeVerifier: string; redirectUri: string; region?: string | null }): Promise<SignInResult> {
    return hosted.exchangeHostedCode(this, input);
  }

  /**
   * The URL of the hosted sign-out page for the current session (on the host of the user's
   * region). The browser comes back to `redirectUri` with `fox_status=signed_out` or
   * `cancelled`; call `signOut()` there to forget the session locally. Null when signed out.
   */
  hostedSignOutUrl(input: { redirectUri: string; state?: string; locale?: "en" | "tr" | "de" }): Promise<string | null> {
    return hosted.hostedSignOutUrl(this, input);
  }

  /** What an invitation token (`fox_invitation` in the emailed link) stands for. Changes nothing. */
  lookupInvitation(input: { token: string }): Promise<InvitationInfo> {
    return invitations.lookupInvitation(this, input);
  }

  /**
   * Accepts an invitation: creates the invited account and signs it in. `password` is needed
   * when the lookup says `password.required`; `name` and `profile` carry the fields the
   * invitation did not set.
   */
  acceptInvitation(input: { token: string; password?: string; name?: string; profile?: Record<string, unknown> }): Promise<SignInResult> {
    return invitations.acceptInvitation(this, input);
  }


  /** The signed-in user's identifiers, the strong factors the account has, and whether changes are frozen. */
  listIdentifiers(): Promise<IdentifierList> {
    return identifiers.listIdentifiers(this);
  }

  /**
   * Starts adding, changing or deleting an email, phone or username (see
   * `foxlogin/frontend/identifiers`). Needs a strong factor on the account (`403
   * strong_factor_required`) except for the first email or phone of an account without one.
   */
  startIdentifierChange(input: { action: "add" | "change" | "delete"; kind: IdentifierKind; identifierId?: string; value?: string }): Promise<IdentifierChange> {
    return identifiers.startIdentifierChange(this, input);
  }

  /** The `old_code` step of an identifier change. */
  submitOldCode(changeId: string, code: string): Promise<IdentifierChange> {
    return identifiers.submitOldCode(this, changeId, code);
  }

  /** The `factor` step with a passkey, low level: the browser options. */
  passkeyOptionsForChange(changeId: string): Promise<PasskeyChallenge> {
    return identifiers.passkeyOptionsForChange(this, changeId);
  }

  /** The `factor` step: `{ totp }`, `{ recoveryCode }` or `{ passkeyToken, credential }`. */
  submitFactor(changeId: string, factor: StrongFactor): Promise<IdentifierChange> {
    return identifiers.submitFactor(this, changeId, factor);
  }

  /** Browser: the `factor` step with the browser's passkey prompt. */
  verifyIdentifierChangeWithPasskey(changeId: string): Promise<IdentifierChange> {
    return passkeys.verifyIdentifierChangeWithPasskey(this, changeId);
  }

  /** Applies the change (with the code sent to the new value when there is one). */
  confirmIdentifierChange(changeId: string, input: { code?: string } = {}): Promise<{ user: User; identifiers: Identifier[] }> {
    return identifiers.confirmIdentifierChange(this, changeId, input);
  }

  /** Sends the open code of the change again. */
  resendIdentifierChangeCode(changeId: string): Promise<IdentifierChange> {
    return identifiers.resendIdentifierChangeCode(this, changeId);
  }

  /** Drops an unfinished change. */
  cancelIdentifierChange(changeId: string): Promise<void> {
    return identifiers.cancelIdentifierChange(this, changeId);
  }

  /** Makes a verified extra value the primary one of its kind. */
  makeIdentifierPrimary(identifierId: string): Promise<{ user?: User; identifiers: Identifier[] }> {
    return identifiers.makeIdentifierPrimary(this, identifierId);
  }

  /** "This was not me", from the dispute link an old value got after a change. Freezes identifier changes. */
  disputeIdentifierChange(input: { token: string; region?: string }): Promise<{ status: string; dispute_id?: string; [k: string]: unknown }> {
    return identifiers.disputeIdentifierChange(this, input);
  }

  /** Restores the old value after a dispute with a strong factor the account had before the change. */
  restoreIdentifierDispute(disputeId: string, factor: StrongFactor): Promise<{ user: User; identifiers: Identifier[] }> {
    return identifiers.restoreIdentifierDispute(this, disputeId, factor);
  }

  /**
   * Starts proving a new sign-in phone (`profile.phone`, the number SMS sign-in texts a code
   * to): a fresh proof of the user (`stepUp()` first if needed), then a code texted to the
   * number. `updateProfile({ profile: { phone } })` refuses this field with `409
   * phone_requires_verification` while the application offers SMS sign-in — use this instead.
   */
  startProfilePhone(input: { phone: string }): Promise<{ status: "code_sent" }> {
    return profile_phone.startProfilePhone(this, input);
  }

  /** Finishes proving the pending phone with the texted code; also needs a fresh proof. */
  confirmProfilePhone(input: { code: string }): Promise<User> {
    return profile_phone.confirmProfilePhone(this, input);
  }

  /** Drops the sign-in phone (a fresh proof of the user; no code, there is nothing to prove). */
  removeProfilePhone(): Promise<User> {
    return profile_phone.removeProfilePhone(this);
  }
}
