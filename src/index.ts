// foxlogin: everything for the frontend in one import (FoxLogin with every feature).
// Prefer the split entry points:
//   foxlogin/frontend (+ foxlogin/frontend/<feature>)  browser and apps, publishable key
//   foxlogin/server                                    your backend, secret key
export { FoxLogin } from "./full.js";
export * from "./frontend.js";
export { envBaseUrl } from "./discovery.js";
