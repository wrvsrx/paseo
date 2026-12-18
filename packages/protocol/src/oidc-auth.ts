import { z } from "zod";

export const OIDC_PROTECTED_RESOURCE_PATH = "/.well-known/oauth-protected-resource/api";
export const OIDC_WS_TICKET_PATH = "/api/auth/ws-ticket";
export const WS_TICKET_PROTOCOL_PREFIX = "paseo.ticket.";

export const OidcAuthChallengeMetadataSchema = z.object({
  issuer: z.string().min(1),
  clientId: z.string().min(1),
  audience: z.string().min(1).optional(),
  scopes: z.array(z.string().min(1)).optional(),
  wsTicketPath: z.string().min(1).optional(),
});
export type OidcAuthChallengeMetadata = z.infer<typeof OidcAuthChallengeMetadataSchema>;

export const OidcProtectedResourceMetadataSchema = z.object({
  resource: z.string().min(1),
  authorization_servers: z.array(z.string().min(1)).min(1),
  scopes_supported: z.array(z.string().min(1)).optional(),
  bearer_methods_supported: z.array(z.string().min(1)).optional(),
  paseo_oidc: z
    .object({
      issuer: z.string().min(1),
      client_id: z.string().min(1),
      audience: z.string().min(1).optional(),
      scopes: z.array(z.string().min(1)).optional(),
      ws_ticket_path: z.string().min(1).optional(),
    })
    .optional(),
});
export type OidcProtectedResourceMetadata = z.infer<typeof OidcProtectedResourceMetadataSchema>;

export const OidcWsTicketResponseSchema = z.object({
  ticket: z.string().min(1),
  expiresAt: z.number().int().positive(),
});
export type OidcWsTicketResponse = z.infer<typeof OidcWsTicketResponseSchema>;

export function buildWsTicketProtocol(ticket: string): string {
  return `${WS_TICKET_PROTOCOL_PREFIX}${ticket}`;
}

export function extractWsTicketProtocol(value: string | undefined): string | null {
  if (!value) {
    return null;
  }
  for (const protocol of value.split(",")) {
    const trimmed = protocol.trim();
    if (trimmed.startsWith(WS_TICKET_PROTOCOL_PREFIX)) {
      const ticket = trimmed.slice(WS_TICKET_PROTOCOL_PREFIX.length);
      if (ticket.length > 0 && /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(ticket)) {
        return trimmed;
      }
    }
  }
  return null;
}

export function extractWsTicketFromProtocol(protocol: string | null): string | null {
  if (!protocol || !protocol.startsWith(WS_TICKET_PROTOCOL_PREFIX)) {
    return null;
  }
  const ticket = protocol.slice(WS_TICKET_PROTOCOL_PREFIX.length);
  return ticket.length > 0 ? ticket : null;
}

export function oidcChallengeFromProtectedResource(
  metadata: OidcProtectedResourceMetadata,
): OidcAuthChallengeMetadata | null {
  const hint = metadata.paseo_oidc;
  if (!hint) {
    return null;
  }
  return {
    issuer: hint.issuer,
    clientId: hint.client_id,
    ...(hint.audience ? { audience: hint.audience } : {}),
    ...(hint.scopes && hint.scopes.length > 0 ? { scopes: hint.scopes } : {}),
    ...(hint.ws_ticket_path ? { wsTicketPath: hint.ws_ticket_path } : {}),
  };
}
