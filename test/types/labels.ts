// Compiled (never run) by `npm test`: label values are a string or a list of strings in every
// model that carries labels, and both shapes can be sent.
import type { Labels, Session, InvitationInfo } from "../../src/index.js";
import type { SessionClaims, User, UserInvitation, FoxLoginAdmin } from "../../src/server.js";

const labels: Labels = { store: "kadikoy", roles: ["owner", "staff"] };

export const user: Pick<User, "labels"> = { labels };
export const session: Pick<Session["user"], "labels"> = { labels };
export const claims: Pick<SessionClaims, "labels"> = { labels };
export const info: Pick<InvitationInfo, "labels"> = { labels };
export const invitation: Pick<UserInvitation, "labels"> = { labels };
// The string-only shape still fits.
export const plain: Pick<User, "labels"> = { labels: { store: "kadikoy" } as Record<string, string> };

export function send(admin: FoxLoginAdmin) {
  return [
    admin.users.create("app_1", { email: "a@b.com", country: "DE", labels }),
    admin.users.create("app_1", { email: "a@b.com", country: "DE", labels: { store: "kadikoy" } }),
    admin.invitations.create("app_1", { email: "a@b.com", country: "DE", labels }),
  ];
}

export function read(u: User): string[] {
  const v = u.labels["roles"];
  return v === undefined ? [] : typeof v === "string" ? [v] : v;
}
