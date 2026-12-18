import { z } from "zod";

export const HostOidcConfigSchema = z.strictObject({
  issuer: z.string().trim().min(1),
  clientId: z.string().trim().min(1),
  audience: z.string().trim().min(1).optional(),
  scopes: z.array(z.string().trim().min(1)).optional(),
  wsTicketPath: z.string().trim().min(1).optional(),
});

export type HostOidcConfig = z.infer<typeof HostOidcConfigSchema>;

export interface StoredOidcSession {
  readonly issuer: string;
  readonly clientId: string;
  readonly audience?: string;
  readonly scopes: readonly string[];
  readonly token: string;
  readonly accessToken?: string;
  readonly idToken?: string;
  readonly refreshToken?: string;
  /** Token expiration timestamp in Unix milliseconds. */
  readonly expiresAt: number;
  readonly tokenEndpoint: string;
  readonly authorizationEndpoint?: string;
  readonly subject?: string;
  readonly email?: string;
  readonly updatedAt: number;
}

export interface PendingOidcHostTarget {
  readonly endpoint: string;
  readonly useTls: boolean;
  readonly serverId?: string;
}

export interface StartOidcSignInInput {
  readonly issuer: string;
  readonly clientId: string;
  readonly audience?: string;
  readonly scopes?: readonly string[];
  readonly wsTicketPath?: string;
  readonly pendingHost?: PendingOidcHostTarget;
}

export type OidcCallbackResult =
  | {
      readonly ok: true;
      readonly oidc: HostOidcConfig;
      readonly pendingHost?: PendingOidcHostTarget;
    }
  | {
      readonly ok: false;
      readonly error: string;
      readonly pendingHost?: PendingOidcHostTarget;
    };

export function normalizeOidcIssuer(issuer: string): string {
  return issuer.trim().replace(/\/+$/u, "");
}

export function hostOidcConfigEquals(
  left: HostOidcConfig | undefined,
  right: HostOidcConfig | undefined,
): boolean {
  if (!left && !right) return true;
  if (!left || !right) return false;
  return (
    normalizeOidcIssuer(left.issuer) === normalizeOidcIssuer(right.issuer) &&
    left.clientId === right.clientId &&
    left.audience === right.audience &&
    left.wsTicketPath === right.wsTicketPath &&
    JSON.stringify(left.scopes ?? []) === JSON.stringify(right.scopes ?? [])
  );
}
