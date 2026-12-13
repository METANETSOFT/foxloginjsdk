export { FoxLogin, memoryStorage, localStorageStorage, regionFromPublishableKey, createPkce } from "./client.js";
export type { FoxLoginOptions, SessionStorage, AuthState, AppConfig, FieldRule, HostedPage, ClientRequestOptions } from "./client.js";
export { BASE_URL_ENV, envBaseUrl } from "./discovery.js";
export type { DiscoveryDocument, DiscoveryOperation, DiscoveryRegion, RequestOptions, ServerKind } from "./discovery.js";
export { FoxLoginError, refusalOf } from "./errors.js";
export type { FoxRefusal } from "./errors.js";
export { isValidEmail, isValidPhone, isValidUsername, normalizePhone } from "./validate.js";
export type { User, Session, TokenPair, SessionClaims, Region, SignInResult, MfaRequired, MfaFactor, GoogleProfileRequired, Passkey, PasskeyChallenge, InvitationInfo, SocialProvider, StepUpResult, Labels, TwoFactorStatus, OwnSession, LinkRequired, MagicLinkResult, RedirectResult } from "./types.js";
