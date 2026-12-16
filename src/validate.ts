// Format checks that run in the browser before anything is sent. The API applies the same
// rules (and decides), so these only give users a faster, clearer error.

/**
 * Checks that `email` looks like an email address: one `@`, something before it, a domain with
 * a dot after it, no spaces, at most 254 characters (64 before the `@`). It does not prove the
 * address exists: Fox Login sends a 6-digit code for that.
 *
 * ```ts
 * isValidEmail("ayse@anka.com.tr"); // true
 * isValidEmail("ayse@anka");        // false: no dot in the domain
 * ```
 */
export function isValidEmail(email: string): boolean {
  const e = email.trim();
  if (e.length > 254) return false;
  const at = e.lastIndexOf("@");
  if (at < 1 || at > 64) return false;
  return /^[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+$/.test(e) && !/\.\./.test(e.slice(at));
}

/**
 * Normalises a phone number to the international (E.164) form Fox Login stores: spaces,
 * dashes and brackets are removed. The number must start with `+` and the country code
 * (`+90` Türkiye, `+49` Germany, `+1` USA…). Returns `null` when it can't be one.
 *
 * ```ts
 * normalizePhone("+90 532 123 45 67"); // "+905321234567"
 * normalizePhone("0532 123 45 67");    // null: the country code is missing
 * ```
 */
export function normalizePhone(phone: string): string | null {
  const p = phone.trim().replace(/[\s\-()]/g, "");
  return /^\+[1-9]\d{6,14}$/.test(p) ? p : null;
}

/** True when `phone` has a `+` and a country code and 7 to 15 digits (see `normalizePhone`). */
export function isValidPhone(phone: string): boolean {
  return normalizePhone(phone) !== null;
}

/**
 * Usernames: 3 to 32 characters, letters, digits, `_`, `.` and `-`, no `@` (so a username never
 * looks like an email). Unique in the application, ignoring case: check with `checkAvailability`.
 */
export function isValidUsername(username: string): boolean {
  return /^[A-Za-z0-9_.-]{3,32}$/.test(username.trim());
}

/**
 * How Fox Login reads the single sign-in box (the server applies the same rule and decides):
 * with `@` → email; else, without spaces, `-`, `(`, `)` and `.`, a `+` and digits → phone; with
 * the application's `identifiers.default_calling_code` a national number of 6+ digits (`0532…`,
 * or `00…` for an international one) → phone `+<code><digits>`; anything else → username
 * (numeric usernames stay usernames without a calling code).
 *
 * ```ts
 * identifierKind("ayse@anka.com");             // { kind: "email", value: "ayse@anka.com" }
 * identifierKind("+90 532 123 45 67");         // { kind: "phone", value: "+905321234567" }
 * identifierKind("0532 123 45 67", "90");      // { kind: "phone", value: "+905321234567" }
 * identifierKind("ayse");                      // { kind: "username", value: "ayse" }
 * ```
 */
export function identifierKind(typed: string, defaultCallingCode?: string | null): { kind: "email" | "phone" | "username"; value: string } {
  const t = typed.trim();
  if (t.includes("@")) return { kind: "email", value: t };
  const compact = t.replace(/[ \-().]/g, "");
  if (/^\+\d+$/.test(compact)) return { kind: "phone", value: compact };
  if (defaultCallingCode && compact.length >= 6 && /^\d+$/.test(compact)) {
    if (compact.startsWith("00")) return { kind: "phone", value: `+${compact.slice(2)}` };
    return { kind: "phone", value: `+${defaultCallingCode}${compact.startsWith("0") ? compact.slice(1) : compact}` };
  }
  return { kind: "username", value: t };
}
