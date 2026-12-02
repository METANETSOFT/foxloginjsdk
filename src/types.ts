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
