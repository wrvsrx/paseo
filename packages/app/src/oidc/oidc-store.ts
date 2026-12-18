import AsyncStorage from "@react-native-async-storage/async-storage";
import type { DaemonClientOidcToken } from "@getpaseo/client/internal/daemon-client";
import { normalizeOidcIssuer, type StoredOidcSession } from "./oidc-types";

export interface OidcSessionStorage {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
}

const STORAGE_KEY = "paseo:oidc:sessions:v1";
const EXPIRY_REFRESH_BUFFER_MS = 60_000;

interface DecodedJwtClaims {
  readonly aud?: string | string[];
  readonly exp?: number;
  readonly sub?: string;
  readonly email?: string;
}

export interface OidcTokenEndpointResponse {
  readonly access_token?: unknown;
  readonly id_token?: unknown;
  readonly refresh_token?: unknown;
  readonly expires_in?: unknown;
}

function decodeBase64UrlToUtf8(input: string): string | null {
  try {
    const padded = input.replace(/-/gu, "+").replace(/_/gu, "/");
    const padLength = (4 - (padded.length % 4)) % 4;
    const base64 = padded + "=".repeat(padLength);
    if (typeof globalThis.atob === "function") {
      const binary = globalThis.atob(base64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      return new TextDecoder().decode(bytes);
    }
    return Buffer.from(base64, "base64").toString("utf8");
  } catch {
    return null;
  }
}

export function decodeJwtClaimsUnsafe(token: string): DecodedJwtClaims | null {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return null;
  }
  const decoded = decodeBase64UrlToUtf8(parts[1]);
  if (!decoded) {
    return null;
  }
  try {
    const parsed = JSON.parse(decoded) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return {
      ...(typeof parsed.aud === "string" || Array.isArray(parsed.aud)
        ? { aud: parsed.aud as string | string[] }
        : {}),
      ...(typeof parsed.exp === "number" && Number.isFinite(parsed.exp) ? { exp: parsed.exp } : {}),
      ...(typeof parsed.sub === "string" ? { sub: parsed.sub } : {}),
      ...(typeof parsed.email === "string" ? { email: parsed.email } : {}),
    };
  } catch {
    return null;
  }
}

function jwtMatchesAudience(claims: DecodedJwtClaims | null, expectedAudience: string): boolean {
  if (!claims?.aud) return false;
  if (typeof claims.aud === "string") {
    return claims.aud === expectedAudience;
  }
  return claims.aud.some((entry) => typeof entry === "string" && entry === expectedAudience);
}

function readTrimmedString(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function pickPreferredBearerToken(input: {
  accessToken: string | undefined;
  accessClaims: DecodedJwtClaims | null;
  idToken: string | undefined;
  idClaims: DecodedJwtClaims | null;
  expectedAudience: string;
}): { token: string; claims: DecodedJwtClaims | null } | null {
  const { accessToken, accessClaims, idToken, idClaims, expectedAudience } = input;
  if (accessToken && accessClaims && jwtMatchesAudience(accessClaims, expectedAudience)) {
    return { token: accessToken, claims: accessClaims };
  }
  if (idToken && idClaims && jwtMatchesAudience(idClaims, expectedAudience)) {
    return { token: idToken, claims: idClaims };
  }
  if (accessToken && accessClaims) return { token: accessToken, claims: accessClaims };
  if (idToken && idClaims) return { token: idToken, claims: idClaims };
  if (accessToken) return { token: accessToken, claims: null };
  return null;
}

/**
 * Selects the best JWT bearer token from a token endpoint response.
 * Different IdPs put the resource-server audience (`aud`) on either `access_token`
 * (e.g. Authentik, Keycloak, Kanidm JWT access tokens) or `id_token` (when
 * `access_token` is opaque). Prefer the JWT whose `aud` matches `expectedAudience`.
 */
export function selectBearerJwtFromTokenResponse(
  response: OidcTokenEndpointResponse,
  expectedAudience: string,
  now: number = Date.now(),
): {
  readonly token: string;
  readonly accessToken?: string;
  readonly idToken?: string;
  readonly refreshToken?: string;
  readonly expiresAt: number;
  readonly subject?: string;
  readonly email?: string;
} | null {
  const accessToken = readTrimmedString(response.access_token);
  const idToken = readTrimmedString(response.id_token);
  const refreshToken = readTrimmedString(response.refresh_token);

  const accessClaims = accessToken ? decodeJwtClaimsUnsafe(accessToken) : null;
  const idClaims = idToken ? decodeJwtClaimsUnsafe(idToken) : null;
  const picked = pickPreferredBearerToken({
    accessToken,
    accessClaims,
    idToken,
    idClaims,
    expectedAudience,
  });
  if (!picked) return null;

  const expiresInMs =
    typeof response.expires_in === "number" && Number.isFinite(response.expires_in)
      ? Math.max(1, response.expires_in) * 1000
      : 5 * 60_000;
  const expiresAt = picked.claims?.exp !== undefined ? picked.claims.exp * 1000 : now + expiresInMs;
  const subject = picked.claims?.sub ?? idClaims?.sub;
  const email = picked.claims?.email ?? idClaims?.email;

  return {
    token: picked.token,
    ...(accessToken ? { accessToken } : {}),
    ...(idToken ? { idToken } : {}),
    ...(refreshToken ? { refreshToken } : {}),
    expiresAt,
    ...(subject ? { subject } : {}),
    ...(email ? { email } : {}),
  };
}

export function oidcSessionKey(issuer: string, clientId: string): string {
  return `${normalizeOidcIssuer(issuer)}::${clientId.trim()}`;
}

export class OidcSessionStore {
  private readonly storage: OidcSessionStorage;
  private readonly inflightRefreshes = new Map<string, Promise<DaemonClientOidcToken | null>>();

  constructor(storage: OidcSessionStorage = AsyncStorage) {
    this.storage = storage;
  }

  private async readAll(): Promise<Record<string, StoredOidcSession>> {
    try {
      const raw = await this.storage.getItem(STORAGE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {};
      }
      return parsed as Record<string, StoredOidcSession>;
    } catch {
      return {};
    }
  }

  private async writeAll(map: Record<string, StoredOidcSession>): Promise<void> {
    await this.storage.setItem(STORAGE_KEY, JSON.stringify(map));
  }

  async getSession(issuer: string, clientId: string): Promise<StoredOidcSession | null> {
    const all = await this.readAll();
    return all[oidcSessionKey(issuer, clientId)] ?? null;
  }

  async saveSession(session: StoredOidcSession): Promise<void> {
    const all = await this.readAll();
    all[oidcSessionKey(session.issuer, session.clientId)] = {
      ...session,
      issuer: normalizeOidcIssuer(session.issuer),
      clientId: session.clientId.trim(),
    };
    await this.writeAll(all);
  }

  async clearSession(issuer: string, clientId: string): Promise<void> {
    const all = await this.readAll();
    const key = oidcSessionKey(issuer, clientId);
    if (!(key in all)) return;
    delete all[key];
    await this.writeAll(all);
  }

  async getValidAccessToken(input: {
    issuer: string;
    clientId: string;
    audience?: string;
    forceRefresh?: boolean;
    fetch?: typeof fetch;
    now?: () => number;
  }): Promise<DaemonClientOidcToken | null> {
    const now = input.now ?? (() => Date.now());
    const key = oidcSessionKey(input.issuer, input.clientId);
    const session = await this.getSession(input.issuer, input.clientId);
    if (!session) {
      return null;
    }

    const currentTime = now();
    if (!input.forceRefresh && session.expiresAt - currentTime > EXPIRY_REFRESH_BUFFER_MS) {
      return { token: session.token, expiresAt: session.expiresAt };
    }

    if (!session.refreshToken || !session.tokenEndpoint) {
      if (session.expiresAt > currentTime) {
        return { token: session.token, expiresAt: session.expiresAt };
      }
      await this.clearSession(input.issuer, input.clientId);
      return null;
    }

    const existingRefresh = this.inflightRefreshes.get(key);
    if (existingRefresh) {
      return existingRefresh;
    }

    const refreshPromise = this.performRefresh({
      session,
      expectedAudience: input.audience ?? session.audience ?? session.clientId,
      fetchImpl: input.fetch ?? globalThis.fetch,
      now,
    }).finally(() => {
      this.inflightRefreshes.delete(key);
    });
    this.inflightRefreshes.set(key, refreshPromise);
    return refreshPromise;
  }

  private async performRefresh(input: {
    session: StoredOidcSession;
    expectedAudience: string;
    fetchImpl: typeof fetch;
    now: () => number;
  }): Promise<DaemonClientOidcToken | null> {
    const { session, expectedAudience, fetchImpl, now } = input;
    if (typeof fetchImpl !== "function" || !session.refreshToken) {
      return null;
    }

    try {
      const form = new URLSearchParams({
        grant_type: "refresh_token",
        client_id: session.clientId,
        refresh_token: session.refreshToken,
      });
      const response = await fetchImpl(session.tokenEndpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: form.toString(),
      });

      if (response.status === 400 || response.status === 401) {
        await this.clearSession(session.issuer, session.clientId);
        return null;
      }
      if (!response.ok) {
        return session.expiresAt > now()
          ? { token: session.token, expiresAt: session.expiresAt }
          : null;
      }

      const body = (await response.json()) as OidcTokenEndpointResponse;
      const selected = selectBearerJwtFromTokenResponse(body, expectedAudience, now());
      if (!selected) {
        return null;
      }

      const updated: StoredOidcSession = {
        ...session,
        token: selected.token,
        ...(selected.accessToken ? { accessToken: selected.accessToken } : {}),
        ...(selected.idToken ? { idToken: selected.idToken } : {}),
        refreshToken: selected.refreshToken ?? session.refreshToken,
        expiresAt: selected.expiresAt,
        ...(selected.subject ? { subject: selected.subject } : {}),
        ...(selected.email ? { email: selected.email } : {}),
        updatedAt: now(),
      };
      await this.saveSession(updated);
      return { token: updated.token, expiresAt: updated.expiresAt };
    } catch {
      return session.expiresAt > now()
        ? { token: session.token, expiresAt: session.expiresAt }
        : null;
    }
  }
}

export const defaultOidcSessionStore = new OidcSessionStore();
