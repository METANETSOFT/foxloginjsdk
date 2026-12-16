/** A random hex state for redirects. */
export function randomState(): string {
  const b = new Uint8Array(16);
  globalThis.crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** sessionStorage key of the social sign-in state. */
export const STATE_KEY = "foxlogin:google_state";
