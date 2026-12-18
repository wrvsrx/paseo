import {
  discoverOidcProtectedResource,
  type DaemonHelloRejection,
} from "@getpaseo/client/internal/daemon-client";
import type { OidcAuthChallengeMetadata } from "@getpaseo/protocol/oidc-auth";
import type { HostProfile } from "@/types/host-connection";
import { startOidcSignIn } from "./oidc-pkce";
import type { HostOidcConfig } from "./oidc-types";

export function buildDirectHttpBaseUrl(endpoint: string, useTls: boolean): string {
  const scheme = useTls ? "https" : "http";
  return `${scheme}://${endpoint}`;
}

export function hostOidcConfigFromChallenge(metadata: OidcAuthChallengeMetadata): HostOidcConfig {
  return {
    issuer: metadata.issuer,
    clientId: metadata.clientId,
    ...(metadata.audience ? { audience: metadata.audience } : {}),
    ...(metadata.scopes && metadata.scopes.length > 0 ? { scopes: [...metadata.scopes] } : {}),
    ...(metadata.wsTicketPath ? { wsTicketPath: metadata.wsTicketPath } : {}),
  };
}

export async function resolveOidcChallengeForDirectHost(input: {
  endpoint: string;
  useTls: boolean;
  rejection?: DaemonHelloRejection | null;
  savedOidc?: HostOidcConfig;
}): Promise<OidcAuthChallengeMetadata | null> {
  if (input.rejection?.oidc) {
    return input.rejection.oidc;
  }
  if (input.savedOidc) {
    return {
      issuer: input.savedOidc.issuer,
      clientId: input.savedOidc.clientId,
      ...(input.savedOidc.audience ? { audience: input.savedOidc.audience } : {}),
      ...(input.savedOidc.scopes ? { scopes: [...input.savedOidc.scopes] } : {}),
      ...(input.savedOidc.wsTicketPath ? { wsTicketPath: input.savedOidc.wsTicketPath } : {}),
    };
  }
  return discoverOidcProtectedResource(buildDirectHttpBaseUrl(input.endpoint, input.useTls));
}

export async function startOidcSignInForSavedHost(input: {
  host: HostProfile;
  rejection?: DaemonHelloRejection | null;
}): Promise<void> {
  const directConnection = input.host.connections.find(
    (connection) => connection.type === "directTcp",
  );
  if (!directConnection) {
    throw new Error("OIDC sign-in is only supported for direct host connections.");
  }
  const useTls = directConnection.useTls ?? false;
  const challenge = await resolveOidcChallengeForDirectHost({
    endpoint: directConnection.endpoint,
    useTls,
    rejection: input.rejection,
    savedOidc: input.host.oidc,
  });
  if (!challenge) {
    throw new Error("Could not discover OIDC configuration for this host.");
  }
  await startOidcSignIn({
    issuer: challenge.issuer,
    clientId: challenge.clientId,
    ...(challenge.audience ? { audience: challenge.audience } : {}),
    ...(challenge.scopes ? { scopes: challenge.scopes } : {}),
    ...(challenge.wsTicketPath ? { wsTicketPath: challenge.wsTicketPath } : {}),
    pendingHost: {
      serverId: input.host.serverId,
      endpoint: directConnection.endpoint,
      useTls,
    },
  });
}
