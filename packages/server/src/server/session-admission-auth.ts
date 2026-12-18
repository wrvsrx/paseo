import { compare } from "bcryptjs";
import type { WSHelloMessage } from "@getpaseo/protocol/messages";
import type { DaemonOidcRuntimeAuth } from "./auth.js";
import { OWNER_PERMISSIONS } from "./authorization/index.js";

import type { SessionAdmission } from "./websocket-server.js";

export type AdmissionFailure =
  | "password_required"
  | "incorrect_password"
  | "oidc_required"
  | "oidc_token_expired"
  | "oidc_token_invalid"
  | "throttled";

type AdmissionResolution = { admission: SessionAdmission } | { rejection: AdmissionFailure };

async function resolveOidcCredentialAdmission(
  credential: Extract<NonNullable<WSHelloMessage["auth"]>, { kind: "oidcTicket" | "oidcToken" }>,
  oidc: DaemonOidcRuntimeAuth | undefined,
  passwordHash: string | undefined,
): Promise<AdmissionResolution> {
  if (!oidc) {
    return { rejection: passwordHash ? "incorrect_password" : "oidc_token_invalid" };
  }
  if (credential.kind === "oidcTicket") {
    const consumed = oidc.ticketStore.consume(credential.ticket);
    if (!consumed) {
      return { rejection: "oidc_token_expired" };
    }
    return {
      admission: {
        principalId: consumed.identity.principalId,
        permissions: OWNER_PERMISSIONS,
        authMethod: "oidc",
        oidcSubject: consumed.identity.subject,
        authExpiresAt: consumed.identity.expiresAt,
      },
    };
  }
  const verified = await oidc.verifier.verifyToken(credential.token);
  if (!verified.ok) {
    return {
      rejection: verified.reason === "expired" ? "oidc_token_expired" : "oidc_token_invalid",
    };
  }
  return {
    admission: {
      principalId: verified.identity.principalId,
      permissions: OWNER_PERMISSIONS,
      authMethod: "oidc",
      oidcSubject: verified.identity.subject,
      authExpiresAt: verified.identity.expiresAt,
    },
  };
}

export async function resolveSessionAdmission(input: {
  credential: WSHelloMessage["auth"];
  passwordHash: string | undefined;
  verifyPassword?: (candidate: string) => Promise<{ ok: boolean; throttled: boolean }>;
  oidc?: DaemonOidcRuntimeAuth;
}): Promise<AdmissionResolution> {
  const { credential, passwordHash, verifyPassword, oidc } = input;
  if (!passwordHash && !oidc) {
    return {
      admission: {
        principalId: "owner",
        permissions: OWNER_PERMISSIONS,
        authMethod: "unprotected",
      },
    };
  }
  if (!credential) {
    return { rejection: oidc ? "oidc_required" : "password_required" };
  }

  if (credential.kind === "oidcTicket" || credential.kind === "oidcToken") {
    return resolveOidcCredentialAdmission(credential, oidc, passwordHash);
  }

  if (credential.kind !== "password" || !passwordHash) {
    return { rejection: oidc ? "oidc_required" : "incorrect_password" };
  }

  if (verifyPassword) {
    const verification = await verifyPassword(credential.password);
    if (verification.throttled) {
      return { rejection: "throttled" };
    }
    return verification.ok
      ? {
          admission: {
            principalId: "owner",
            permissions: OWNER_PERMISSIONS,
            authMethod: "password",
          },
        }
      : { rejection: "incorrect_password" };
  }
  const ok = await compare(credential.password, passwordHash);
  return ok
    ? {
        admission: {
          principalId: "owner",
          permissions: OWNER_PERMISSIONS,
          authMethod: "password",
        },
      }
    : { rejection: "incorrect_password" };
}
