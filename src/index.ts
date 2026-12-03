export { FoxLogin, memoryStorage, localStorageStorage, regionFromPublishableKey } from "./client.js";
export type { FoxLoginOptions, SessionStorage, AuthState, AppConfig, FieldRule } from "./client.js";
export { FoxLoginError } from "./errors.js";
export { isValidEmail, isValidPhone, isValidUsername, normalizePhone } from "./validate.js";
export type { User, Session, TokenPair, SessionClaims, Region, SignInResult, MfaRequired, GoogleProfileRequired } from "./types.js";
