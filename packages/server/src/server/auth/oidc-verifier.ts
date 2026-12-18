import { constants as cryptoConstants, createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { JsonWebKey, KeyObject } from "node:crypto";
import {
  OIDC_WS_TICKET_PATH,
  type OidcAuthChallengeMetadata,
  type OidcProtectedResourceMetadata,
} from "@getpaseo/protocol/oidc-auth";

export interface DaemonOidcAuthConfig {
  readonly enabled: boolean;
  readonly issuer: string;
  readonly clientId: string;
  readonly audience?: string;
  readonly scopes?: readonly string[];
  readonly allowedEmails?: readonly string[];
  readonly allowedSubjects?: readonly string[];
  readonly allowedGroups?: readonly string[];
  readonly groupsClaim?: string;
  readonly clockSkewSeconds?: number;
}

export interface VerifiedOidcIdentity {
  readonly principalId: string;
  readonly subject: string;
  readonly issuer: string;
  readonly email?: string;
  readonly groups?: readonly string[];
  /** Token expiration timestamp in Unix milliseconds. */
  readonly expiresAt: number;
}

export type OidcSessionRefreshErrorCode =
  | "oidc_not_configured"
  | "oidc_session_required"
  | "oidc_token_expired"
  | "oidc_token_invalid"
  | "oidc_subject_mismatch";

export class OidcSessionRefreshError extends Error {
  public readonly code: OidcSessionRefreshErrorCode;

  constructor(code: OidcSessionRefreshErrorCode, message: string) {
    super(message);
    this.name = "OidcSessionRefreshError";
    this.code = code;
  }
}

export type OidcVerificationResult =
  | { readonly ok: true; readonly identity: VerifiedOidcIdentity }
  | {
      readonly ok: false;
      readonly reason: "expired" | "invalid" | "unauthorized";
      readonly message: string;
    };

interface OidcDiscoveryDocument {
  issuer: string;
  jwks_uri: string;
}

interface JwkWithMeta extends JsonWebKey {
  kid?: string;
  use?: string;
  alg?: string;
}

interface CachedJwk {
  kid?: string;
  alg?: string;
  use?: string;
  key: KeyObject;
}

interface JwtHeader {
  alg?: unknown;
  kid?: unknown;
  typ?: unknown;
}

interface JwtPayload {
  iss?: unknown;
  sub?: unknown;
  aud?: unknown;
  exp?: unknown;
  nbf?: unknown;
  email?: unknown;
  email_verified?: unknown;
  [claim: string]: unknown;
}

const DEFAULT_SCOPES = ["openid", "profile", "email"] as const;
const DEFAULT_GROUPS_CLAIM = "groups";
const DEFAULT_CLOCK_SKEW_SECONDS = 30;
const DEFAULT_JWKS_CACHE_TTL_MS = 5 * 60_000;
const DEFAULT_FORCED_REFRESH_COOLDOWN_MS = 10_000;
const MAX_JWT_BYTES = 16 * 1024;

type SupportedAlgorithm =
  | "RS256"
  | "RS384"
  | "RS512"
  | "PS256"
  | "PS384"
  | "PS512"
  | "ES256"
  | "ES384"
  | "ES512"
  | "EdDSA";

const SUPPORTED_ALGORITHMS = new Set<string>([
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "ES256",
  "ES384",
  "ES512",
  "EdDSA",
]);

function normalizeIssuer(issuer: string): string {
  return issuer.trim().replace(/\/+$/, "");
}

function decodeBase64UrlToBuffer(segment: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    return null;
  }
  try {
    return Buffer.from(segment, "base64url");
  } catch {
    return null;
  }
}

function decodeJsonSegment<T>(segment: string): T | null {
  const buf = decodeBase64UrlToBuffer(segment);
  if (!buf) {
    return null;
  }
  try {
    const parsed = JSON.parse(buf.toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as T) : null;
  } catch {
    return null;
  }
}

function verifySignature(
  alg: SupportedAlgorithm,
  signingInput: Buffer,
  signature: Buffer,
  key: KeyObject,
): boolean {
  try {
    switch (alg) {
      case "RS256":
        return cryptoVerify("sha256", signingInput, key, signature);
      case "RS384":
        return cryptoVerify("sha384", signingInput, key, signature);
      case "RS512":
        return cryptoVerify("sha512", signingInput, key, signature);
      case "PS256":
        return cryptoVerify(
          "sha256",
          signingInput,
          {
            key,
            padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32,
          },
          signature,
        );
      case "PS384":
        return cryptoVerify(
          "sha384",
          signingInput,
          {
            key,
            padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
            saltLength: 48,
          },
          signature,
        );
      case "PS512":
        return cryptoVerify(
          "sha512",
          signingInput,
          {
            key,
            padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
            saltLength: 64,
          },
          signature,
        );
      case "ES256":
        return cryptoVerify("sha256", signingInput, { key, dsaEncoding: "ieee-p1363" }, signature);
      case "ES384":
        return cryptoVerify("sha384", signingInput, { key, dsaEncoding: "ieee-p1363" }, signature);
      case "ES512":
        return cryptoVerify("sha512", signingInput, { key, dsaEncoding: "ieee-p1363" }, signature);
      case "EdDSA":
        return cryptoVerify(null, signingInput, key, signature);
    }
  } catch {
    return false;
  }
}

function audienceMatches(aud: unknown, expected: string): boolean {
  if (typeof aud === "string") {
    return aud === expected;
  }
  if (Array.isArray(aud)) {
    return aud.some((entry) => typeof entry === "string" && entry === expected);
  }
  return false;
}

export function hasOidcIdentityAllowlist(config: DaemonOidcAuthConfig): boolean {
  return (
    (config.allowedEmails?.length ?? 0) > 0 ||
    (config.allowedSubjects?.length ?? 0) > 0 ||
    (config.allowedGroups?.length ?? 0) > 0
  );
}

export interface OidcJwtVerifierOptions {
  readonly config: DaemonOidcAuthConfig;
  readonly fetch?: typeof fetch;
  readonly now?: () => number;
  readonly jwksCacheTtlMs?: number;
  readonly forcedRefreshCooldownMs?: number;
}

export class OidcJwtVerifier {
  private readonly config: DaemonOidcAuthConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly jwksCacheTtlMs: number;
  private readonly forcedRefreshCooldownMs: number;
  private readonly expectedIssuer: string;
  private readonly expectedAudience: string;
  private readonly allowedEmails: Set<string>;
  private readonly allowedSubjects: Set<string>;
  private readonly allowedGroups: Set<string>;
  private readonly groupsClaim: string;
  private readonly clockSkewSeconds: number;

  private discovery: OidcDiscoveryDocument | null = null;
  private jwks: CachedJwk[] = [];
  private jwksFetchedAt = 0;
  private lastForcedRefreshAt = 0;
  private inflightRefresh: Promise<CachedJwk[]> | null = null;

  constructor(options: OidcJwtVerifierOptions) {
    this.config = options.config;
    this.fetchImpl = options.fetch ?? globalThis.fetch;
    this.now = options.now ?? (() => Date.now());
    this.jwksCacheTtlMs = options.jwksCacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS;
    this.forcedRefreshCooldownMs =
      options.forcedRefreshCooldownMs ?? DEFAULT_FORCED_REFRESH_COOLDOWN_MS;
    this.expectedIssuer = normalizeIssuer(options.config.issuer);
    this.expectedAudience = options.config.audience?.trim() || options.config.clientId.trim();
    this.allowedEmails = new Set(
      (options.config.allowedEmails ?? [])
        .map((email) => email.trim().toLowerCase())
        .filter(Boolean),
    );
    this.allowedSubjects = new Set(
      (options.config.allowedSubjects ?? []).map((subject) => subject.trim()).filter(Boolean),
    );
    this.allowedGroups = new Set(
      (options.config.allowedGroups ?? []).map((group) => group.trim()).filter(Boolean),
    );
    this.groupsClaim = options.config.groupsClaim?.trim() || DEFAULT_GROUPS_CLAIM;
    this.clockSkewSeconds = options.config.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  }

  public getChallengeMetadata(): OidcAuthChallengeMetadata {
    const scopes =
      this.config.scopes && this.config.scopes.length > 0
        ? [...this.config.scopes]
        : [...DEFAULT_SCOPES];
    return {
      issuer: this.expectedIssuer,
      clientId: this.config.clientId,
      ...(this.expectedAudience !== this.config.clientId
        ? { audience: this.expectedAudience }
        : {}),
      scopes,
      wsTicketPath: OIDC_WS_TICKET_PATH,
    };
  }

  public getProtectedResourceMetadata(resourceOrigin: string): OidcProtectedResourceMetadata {
    const challenge = this.getChallengeMetadata();
    return {
      resource: resourceOrigin.replace(/\/+$/, ""),
      authorization_servers: [challenge.issuer],
      scopes_supported: challenge.scopes,
      bearer_methods_supported: ["header"],
      paseo_oidc: {
        issuer: challenge.issuer,
        client_id: challenge.clientId,
        ...(challenge.audience ? { audience: challenge.audience } : {}),
        scopes: challenge.scopes,
        ws_ticket_path: OIDC_WS_TICKET_PATH,
      },
    };
  }

  private parseJwtToken(token: string):
    | {
        ok: true;
        alg: SupportedAlgorithm;
        kid: string | undefined;
        payload: JwtPayload;
        signingInput: Buffer;
        signature: Buffer;
      }
    | Extract<OidcVerificationResult, { ok: false }> {
    const trimmed = token.trim();
    if (!trimmed || trimmed.length > MAX_JWT_BYTES) {
      return { ok: false, reason: "invalid", message: "Invalid JWT length" };
    }

    const parts = trimmed.split(".");
    const [encodedHeader, encodedPayload, encodedSignature] = parts;
    if (parts.length !== 3 || !encodedHeader || !encodedPayload || !encodedSignature) {
      return { ok: false, reason: "invalid", message: "Malformed JWT" };
    }

    const header = decodeJsonSegment<JwtHeader>(encodedHeader);
    const payload = decodeJsonSegment<JwtPayload>(encodedPayload);
    const signature = decodeBase64UrlToBuffer(encodedSignature);
    if (!header || !payload || !signature) {
      return { ok: false, reason: "invalid", message: "Unable to decode JWT" };
    }

    if (typeof header.alg !== "string" || !SUPPORTED_ALGORITHMS.has(header.alg)) {
      return { ok: false, reason: "invalid", message: "Unsupported JWT algorithm" };
    }
    return {
      ok: true,
      alg: header.alg as SupportedAlgorithm,
      kid: typeof header.kid === "string" && header.kid.length > 0 ? header.kid : undefined,
      payload,
      signingInput: Buffer.from(`${encodedHeader}.${encodedPayload}`, "ascii"),
      signature,
    };
  }

  private validateJwtClaims(
    payload: JwtPayload,
  ): { ok: true; subject: string; exp: number } | Extract<OidcVerificationResult, { ok: false }> {
    if (typeof payload.iss !== "string" || normalizeIssuer(payload.iss) !== this.expectedIssuer) {
      return { ok: false, reason: "invalid", message: "JWT issuer mismatch" };
    }
    if (!audienceMatches(payload.aud, this.expectedAudience)) {
      return { ok: false, reason: "invalid", message: "JWT audience mismatch" };
    }
    if (typeof payload.sub !== "string" || payload.sub.trim().length === 0) {
      return { ok: false, reason: "invalid", message: "JWT missing subject" };
    }
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
      return { ok: false, reason: "invalid", message: "JWT missing exp" };
    }

    const nowSeconds = Math.floor(this.now() / 1000);
    if (nowSeconds > payload.exp + this.clockSkewSeconds) {
      return { ok: false, reason: "expired", message: "JWT expired" };
    }
    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) {
        return { ok: false, reason: "invalid", message: "JWT invalid nbf" };
      }
      if (nowSeconds + this.clockSkewSeconds < payload.nbf) {
        return { ok: false, reason: "invalid", message: "JWT not yet valid" };
      }
    }
    return { ok: true, subject: payload.sub.trim(), exp: payload.exp };
  }

  public async verifyToken(token: string): Promise<OidcVerificationResult> {
    if (!hasOidcIdentityAllowlist(this.config)) {
      return {
        ok: false,
        reason: "unauthorized",
        message: "OIDC identity allowlist is empty",
      };
    }

    const parsed = this.parseJwtToken(token);
    if (!parsed.ok) {
      return parsed;
    }

    const claims = this.validateJwtClaims(parsed.payload);
    if (!claims.ok) {
      return claims;
    }

    const verified = await this.verifyWithJwks(
      parsed.alg,
      parsed.kid,
      parsed.signingInput,
      parsed.signature,
    );
    if (!verified) {
      return { ok: false, reason: "invalid", message: "Invalid JWT signature" };
    }

    const email =
      typeof parsed.payload.email === "string" && parsed.payload.email.trim().length > 0
        ? parsed.payload.email.trim().toLowerCase()
        : undefined;
    const emailVerified = parsed.payload.email_verified !== false;
    const rawGroups = parsed.payload[this.groupsClaim];
    const groups = Array.isArray(rawGroups)
      ? rawGroups.filter((group): group is string => typeof group === "string" && group.length > 0)
      : undefined;

    if (!this.isIdentityAllowed({ subject: claims.subject, email, emailVerified, groups })) {
      return {
        ok: false,
        reason: "unauthorized",
        message: "Authenticated identity is not permitted on this host",
      };
    }

    return {
      ok: true,
      identity: {
        principalId: `oidc:${claims.subject}`,
        subject: claims.subject,
        issuer: this.expectedIssuer,
        ...(email ? { email } : {}),
        ...(groups ? { groups } : {}),
        expiresAt: Math.floor(claims.exp * 1000),
      },
    };
  }

  private isIdentityAllowed(input: {
    subject: string;
    email: string | undefined;
    emailVerified: boolean;
    groups: readonly string[] | undefined;
  }): boolean {
    if (this.allowedSubjects.has(input.subject)) {
      return true;
    }
    if (input.email && input.emailVerified && this.allowedEmails.has(input.email)) {
      return true;
    }
    if (input.groups && input.groups.some((group) => this.allowedGroups.has(group))) {
      return true;
    }
    return false;
  }

  private async verifyWithJwks(
    alg: SupportedAlgorithm,
    kid: string | undefined,
    signingInput: Buffer,
    signature: Buffer,
  ): Promise<boolean> {
    let keys = await this.getJwks(false);
    if (this.tryVerifyCandidates(keys, alg, kid, signingInput, signature)) {
      return true;
    }

    // Key rotation: retry once with a forced JWKS refresh if cooldown allows.
    const canForceRefresh = this.now() - this.lastForcedRefreshAt >= this.forcedRefreshCooldownMs;
    if (canForceRefresh) {
      keys = await this.getJwks(true);
      if (this.tryVerifyCandidates(keys, alg, kid, signingInput, signature)) {
        return true;
      }
    }
    return false;
  }

  private tryVerifyCandidates(
    keys: readonly CachedJwk[],
    alg: SupportedAlgorithm,
    kid: string | undefined,
    signingInput: Buffer,
    signature: Buffer,
  ): boolean {
    const candidates = keys.filter((entry) => {
      if (entry.use && entry.use !== "sig") {
        return false;
      }
      if (entry.alg && entry.alg !== alg) {
        return false;
      }
      if (kid && entry.kid && entry.kid !== kid) {
        return false;
      }
      return true;
    });
    for (const candidate of candidates) {
      if (verifySignature(alg, signingInput, signature, candidate.key)) {
        return true;
      }
    }
    return false;
  }

  private async getJwks(forceRefresh: boolean): Promise<CachedJwk[]> {
    const now = this.now();
    if (!forceRefresh && this.jwks.length > 0 && now - this.jwksFetchedAt < this.jwksCacheTtlMs) {
      return this.jwks;
    }
    if (this.inflightRefresh) {
      return this.inflightRefresh;
    }
    if (forceRefresh) {
      this.lastForcedRefreshAt = now;
    }

    this.inflightRefresh = this.fetchJwks(forceRefresh)
      .then((keys) => {
        this.jwks = keys;
        this.jwksFetchedAt = this.now();
        return keys;
      })
      .finally(() => {
        this.inflightRefresh = null;
      });
    return this.inflightRefresh;
  }

  private async fetchDiscovery(forceRefresh: boolean): Promise<OidcDiscoveryDocument> {
    if (!forceRefresh && this.discovery) {
      return this.discovery;
    }
    const url = `${this.expectedIssuer}/.well-known/openid-configuration`;
    const response = await this.fetchImpl(url, {
      headers: { accept: "application/json" },
    });
    if (!response.ok) {
      throw new Error(`OIDC discovery failed with HTTP ${response.status}`);
    }
    const body = (await response.json()) as { issuer?: unknown; jwks_uri?: unknown };
    if (typeof body.issuer !== "string" || typeof body.jwks_uri !== "string") {
      throw new Error("OIDC discovery document missing issuer or jwks_uri");
    }
    if (normalizeIssuer(body.issuer) !== this.expectedIssuer) {
      throw new Error("OIDC discovery issuer does not match configured issuer");
    }
    this.discovery = { issuer: body.issuer, jwks_uri: body.jwks_uri };
    return this.discovery;
  }

  private async fetchJwks(forceRefresh: boolean): Promise<CachedJwk[]> {
    const discovery = await this.fetchDiscovery(forceRefresh);
    const response = await this.fetchImpl(discovery.jwks_uri, {
      headers: { accept: "application/json" },
    });
    if (!response.ok) {
      throw new Error(`OIDC JWKS fetch failed with HTTP ${response.status}`);
    }
    const body = (await response.json()) as { keys?: unknown };
    if (!Array.isArray(body.keys)) {
      throw new Error("OIDC JWKS response missing keys array");
    }
    const parsed: CachedJwk[] = [];
    for (const rawKey of body.keys) {
      if (!rawKey || typeof rawKey !== "object") {
        continue;
      }
      const jwk = rawKey as JwkWithMeta;
      if (jwk.use && jwk.use !== "sig") {
        continue;
      }
      try {
        const key = createPublicKey({ key: jwk, format: "jwk" });
        parsed.push({
          ...(typeof jwk.kid === "string" ? { kid: jwk.kid } : {}),
          ...(typeof jwk.alg === "string" ? { alg: jwk.alg } : {}),
          ...(typeof jwk.use === "string" ? { use: jwk.use } : {}),
          key,
        });
      } catch {
        // Ignore unsupported JWK entries (e.g., encryption keys or unknown curves).
      }
    }
    return parsed;
  }
}
