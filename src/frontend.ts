// foxlogin/frontend: the browser / app client, smallest form.
//
//   import { FoxLoginFrontend } from "foxlogin/frontend";
//   import { registerPasskey } from "foxlogin/frontend/passkeys"; // only if you use passkeys
//
// FoxLoginFrontend has sign-up, sign-in (password, email code), password reset, the second
// sign-in step with a code, tokens, profile and sessions. Every other feature is its own module
// of functions that take the client as their first argument, so a bundler leaves out what the
// application does not import:
//   foxlogin/frontend/social       Google, Microsoft, GitHub, Apple; account linking
//   foxlogin/frontend/magic-link   sign-in links by email
//   foxlogin/frontend/passkeys     passkeys (WebAuthn)
//   foxlogin/frontend/mfa          authenticator app, SMS and email second factors, step-up
//   foxlogin/frontend/sms          sign-in with an SMS code
//   foxlogin/frontend/hosted       the hosted sign-in pages
//   foxlogin/frontend/invitations  invitation links
//   foxlogin/frontend/identifiers  the user's emails, phones and usernames (add, change, delete)
//   foxlogin/frontend/profile-phone  the sign-in phone, proved with a texted code and a fresh proof
// `FoxLogin` from "foxlogin" (or "foxlogin/frontend/all") is the same client with every
// feature as a method.
export { FoxLoginFrontend, memoryStorage, localStorageStorage, regionFromPublishableKey, storageKeyForKey } from "./client.js";
export type { FoxLoginOptions, SessionStorage, AuthState, AppConfig, FieldRule, FieldMode, HostedPage, ClientRequestOptions, CompleteSignUpInput } from "./client.js";
export { createPkce, createNativeNonce, sha256Hex } from "./pkce.js";
export { BASE_URL_ENV } from "./discovery.js";
export type { DiscoveryDocument, DiscoveryOperation, DiscoveryRegion, RequestOptions, ServerKind } from "./discovery.js";
export { FoxLoginError, refusalOf, ErrorCodes } from "./errors.js";
export type { FoxRefusal, ErrorCode } from "./errors.js";
export { isValidEmail, isValidPhone, isValidUsername, normalizePhone, identifierKind } from "./validate.js";
export type { User, Session, TokenPair, SessionClaims, Region, SignInResult, MfaRequired, MfaFactor, GoogleProfileRequired, Passkey, PasskeyChallenge, InvitationInfo, SocialProvider, StepUpResult, Labels, TwoFactorStatus, OwnSession, LinkRequired, EmailCodeRequired, SocialLinkReady, SocialAccount, SocialLinkStart, NativeNonce, NativeProvider, MagicLinkResult, RedirectResult, Identifier, IdentifierKind, IdentifierChange, IdentifierChangeStep, IdentifierList, StrongFactor, Requirement, RequirementsDetails, RequirementsResult, SignUpResult } from "./types.js";
