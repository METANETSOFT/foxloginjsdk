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
