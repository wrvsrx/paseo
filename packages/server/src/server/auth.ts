import { compare, hash, hashSync } from "bcryptjs";
import type { Request, RequestHandler } from "express";
import { OIDC_PROTECTED_RESOURCE_PATH } from "@getpaseo/protocol/oidc-auth";
import type { DaemonPasswordStore } from "./auth/daemon-password-store.js";
import type {
  DaemonOidcAuthConfig,
  OidcJwtVerifier,
  VerifiedOidcIdentity,
} from "./auth/oidc-verifier.js";
import type { OidcWsTicketStore } from "./auth/ws-ticket-store.js";
import { isOwnerSocket } from "./owner-ipc.js";

export const DAEMON_PASSWORD_BCRYPT_COST = 12;
export const DAEMON_PASSWORD_MAX_UTF8_BYTES = 72;

export interface DaemonPasswordVerification {
  ok: boolean;
  throttled: boolean;
}

export interface DaemonOidcRuntimeAuth {
  readonly verifier: OidcJwtVerifier;
  readonly ticketStore: OidcWsTicketStore;
}

export interface DaemonAuthConfig {
  password?: string;
  managedByEnv?: boolean;
  passwordStore?: DaemonPasswordStore;
  getPasswordHash?: () => string | undefined;
  verifyPassword?: (token: string) => Promise<DaemonPasswordVerification>;
  oidcConfig?: DaemonOidcAuthConfig;
  oidc?: DaemonOidcRuntimeAuth;
}

export interface OidcAuthenticatedRequest extends Request {
  oidcIdentity?: VerifiedOidcIdentity;
}

export interface BearerAuthRejectContext {
  path: string;
  method: string;
  hasToken: boolean;
}

interface BearerValidationInput {
  password: string | undefined;
  token: string | null;
}

export async function isBearerTokenValidAsync(input: BearerValidationInput): Promise<boolean> {
  if (!input.password) {
    return true;
  }
  if (input.token === null) {
    return false;
  }

  return compare(input.token, input.password);
}

export function hashDaemonPassword(password: string): string {
  return hashSync(password, DAEMON_PASSWORD_BCRYPT_COST);
}

export function hashDaemonPasswordAsync(password: string): Promise<string> {
  return hash(password, DAEMON_PASSWORD_BCRYPT_COST);
}

export function resolveDaemonPasswordHash(auth: DaemonAuthConfig | undefined): string | undefined {
  return auth?.getPasswordHash ? auth.getPasswordHash() : auth?.password;
}

export async function verifyDaemonPasswordToken(
  auth: DaemonAuthConfig | undefined,
  token: string | null,
): Promise<DaemonPasswordVerification> {
  const password = resolveDaemonPasswordHash(auth);
  if (!password) {
    return { ok: true, throttled: false };
  }
  if (token === null) {
    return { ok: false, throttled: false };
  }
  if (auth?.verifyPassword) {
    return auth.verifyPassword(token);
  }
  return { ok: await compare(token, password), throttled: false };
}

export function extractHttpBearerToken(value: string | undefined): string | null {
  if (!value) {
    return null;
  }
  const [scheme, ...tokenParts] = value.trim().split(/\s+/);
  if (scheme !== "Bearer" || tokenParts.length !== 1) {
    return null;
  }
  return tokenParts[0] ?? null;
}

export function extractWsBearerProtocol(value: string | undefined): string | null {
  if (!value) {
    return null;
  }

  for (const protocol of value.split(",")) {
    const trimmed = protocol.trim();
    const segments = trimmed.split(".");
    if (segments[0] === "paseo" && segments[1] === "bearer" && segments.length >= 3) {
      return trimmed;
    }
  }

  return null;
}

export function extractWsBearerToken(protocol: string | null): string | null {
  if (!protocol) {
    return null;
  }
  const segments = protocol.split(".");
  if (segments[0] !== "paseo" || segments[1] !== "bearer" || segments.length < 3) {
    return null;
  }
  return segments.slice(2).join(".");
}

export function buildRequestOrigin(req: Request): string {
  const protoHeader = req.header("x-forwarded-proto");
  const proto =
    typeof protoHeader === "string" && protoHeader.trim().length > 0
      ? protoHeader.split(",")[0]?.trim() || req.protocol
      : req.protocol;
  const host =
    req.header("x-forwarded-host")?.split(",")[0]?.trim() || req.header("host") || "localhost";
  return `${proto}://${host}`;
}

export function createRequireBearerMiddleware(
  auth: DaemonAuthConfig | undefined,
  onReject?: (context: BearerAuthRejectContext) => void,
): RequestHandler {
  return (req, res, next) => {
    const password = resolveDaemonPasswordHash(auth);
    const oidc = auth?.oidc;
    if (
      (!password && !oidc) ||
      isOwnerSocket(req.socket) ||
      shouldBypassBearerAuth(req.method, req.path)
    ) {
      next();
      return;
    }

    void (async () => {
      try {
        const token = extractHttpBearerToken(req.header("authorization"));
        if (oidc && token !== null) {
          const oidcResult = await oidc.verifier.verifyToken(token);
          if (oidcResult.ok) {
            (req as OidcAuthenticatedRequest).oidcIdentity = oidcResult.identity;
            next();
            return;
          }
        }

        if (password) {
          const verification = await verifyDaemonPasswordToken(auth, token);
          if (verification.ok) {
            next();
            return;
          }
          if (verification.throttled) {
            onReject?.({
              path: req.path,
              method: req.method,
              hasToken: token !== null,
            });
            res.status(429).json({ error: "Too many authentication attempts" });
            return;
          }
        }

        onReject?.({
          path: req.path,
          method: req.method,
          hasToken: token !== null,
        });
        if (oidc) {
          const metadataUrl = `${buildRequestOrigin(req)}${OIDC_PROTECTED_RESOURCE_PATH}`;
          res.setHeader("WWW-Authenticate", `Bearer resource_metadata="${metadataUrl}"`);
        }
        res.status(401).json({ error: "Unauthorized" });
      } catch (error) {
        next(error);
      }
    })();
  };
}

const SELF_AUTHENTICATING_ROUTES = new Set([
  "/api/files/download",
  "/_internal/mcp/agents",
  OIDC_PROTECTED_RESOURCE_PATH,
]);

function isBearerFreeRoute(path: string): boolean {
  return path === "/api/health" || SELF_AUTHENTICATING_ROUTES.has(path);
}

export function shouldBypassBearerAuth(method: string, path: string): boolean {
  if (method === "OPTIONS") {
    return true;
  }
  return isBearerFreeRoute(path);
}

export type AgentMcpCaller =
  | { kind: "agent"; agentId: string }
  | { kind: "owner"; callerAgentId: string | undefined }
  | { kind: "forbidden"; reason: string }
  | { kind: "throttled" }
  | { kind: "unauthorized" };

export interface ResolveAgentMcpCallerInput {
  authorizationHeader: string | undefined;
  queryCallerAgentId: string | undefined;
  resolveAgentToken: (token: string) => string | null;
  localIpc?: boolean;
  passwordHash: string | undefined;
  verifyPassword?: (token: string) => Promise<DaemonPasswordVerification>;
}

/**
 * Resolves the authenticated caller for `/_internal/mcp/agents`, which is exempt from the
 * global daemon-password middleware and enforces its own auth boundary. Fails
 * closed even when no daemon password is configured so callers cannot drop
 * credentials to become an unrestricted owner.
 *
 * Resolution order:
 * 1. Per-agent capability token -> agent caller strictly bound to its agentId
 *    (rejects mismatched `?callerAgentId=` with `forbidden`).
 * 2. Local IPC without an agent token -> owner caller.
 * 3. Configured daemon password -> owner caller (or `throttled` under rate limit).
 * 4. Anything else -> `unauthorized`.
 */
export async function resolveAgentMcpCaller(
  input: ResolveAgentMcpCallerInput,
): Promise<AgentMcpCaller> {
  const token = extractHttpBearerToken(input.authorizationHeader);
  if (token === null) {
    if (input.localIpc && !input.authorizationHeader)
      return { kind: "owner", callerAgentId: input.queryCallerAgentId || undefined };
    return { kind: "unauthorized" };
  }

  const boundAgentId = input.resolveAgentToken(token);
  if (boundAgentId !== null) {
    if (input.queryCallerAgentId !== undefined && input.queryCallerAgentId !== boundAgentId) {
      return {
        kind: "forbidden",
        reason: "callerAgentId does not match token",
      };
    }
    return { kind: "agent", agentId: boundAgentId };
  }

  if (input.passwordHash) {
    const verification = input.verifyPassword
      ? await input.verifyPassword(token)
      : { ok: await compare(token, input.passwordHash), throttled: false };
    if (verification.ok) {
      return { kind: "owner", callerAgentId: input.queryCallerAgentId || undefined };
    }
    if (verification.throttled) {
      return { kind: "throttled" };
    }
  }

  return { kind: "unauthorized" };
}
