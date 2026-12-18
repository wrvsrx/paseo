import {
  defaultOidcSessionStore,
  selectBearerJwtFromTokenResponse,
  type OidcSessionStore,
  type OidcTokenEndpointResponse,
} from "./oidc-store";
import {
  normalizeOidcIssuer,
  type HostOidcConfig,
  type OidcCallbackResult,
  type PendingOidcHostTarget,
  type StartOidcSignInInput,
} from "./oidc-types";

const PENDING_TX_STORAGE_KEY = "paseo:oidc:pending-pkce:v1";
const PENDING_TX_TTL_MS = 10 * 60_000;
const DEFAULT_SCOPES = ["openid", "profile", "email"] as const;

interface PendingPkceTransaction {
  readonly state: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
  readonly issuer: string;
  readonly clientId: string;
  readonly audience?: string;
  readonly scopes: readonly string[];
  readonly wsTicketPath?: string;
  readonly tokenEndpoint: string;
  readonly authorizationEndpoint: string;
  readonly createdAt: number;
  readonly pendingHost?: PendingOidcHostTarget;
}

interface OidcDiscoveryResponse {
  readonly issuer?: unknown;
  readonly authorization_endpoint?: unknown;
  readonly token_endpoint?: unknown;
}

interface CapturedOidcCallbackParams {
  readonly code: string | null;
  readonly state: string | null;
  readonly error: string | null;
  readonly errorDescription: string | null;
}

export const isWebOidcSupported = true;

function readOidcCallbackParamsFromWindow(): CapturedOidcCallbackParams | null {
  if (typeof window === "undefined" || !window.location) {
    return null;
  }
  try {
    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    const state = params.get("state");
    const error = params.get("error");
    const errorDescription = params.get("error_description");
    if (!code && !error) {
      return null;
    }
    return { code, state, error, errorDescription };
  } catch {
    return null;
  }
}

// Capture callback parameters synchronously at module load before Expo Router's
// initial startup <Redirect> can replace the URL and strip `?code=&state=`.
let capturedCallbackParams: CapturedOidcCallbackParams | null = readOidcCallbackParamsFromWindow();

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return globalThis.btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/gu, "");
}

function generateRandomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

async function computePkceChallenge(codeVerifier: string): Promise<string> {
  const data = new TextEncoder().encode(codeVerifier);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
  return bytesToBase64Url(new Uint8Array(digest));
}

async function discoverOidcEndpoints(
  issuer: string,
  fetchImpl: typeof fetch,
): Promise<{ authorizationEndpoint: string; tokenEndpoint: string }> {
  const normalized = normalizeOidcIssuer(issuer);
  const response = await fetchImpl(`${normalized}/.well-known/openid-configuration`, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`OIDC discovery failed with HTTP ${response.status}`);
  }
  const doc = (await response.json()) as OidcDiscoveryResponse;
  if (
    typeof doc.authorization_endpoint !== "string" ||
    typeof doc.token_endpoint !== "string" ||
    doc.authorization_endpoint.trim().length === 0 ||
    doc.token_endpoint.trim().length === 0
  ) {
    throw new Error("OIDC discovery document missing authorization_endpoint or token_endpoint");
  }
  if (typeof doc.issuer === "string" && normalizeOidcIssuer(doc.issuer) !== normalized) {
    throw new Error("OIDC discovery issuer mismatch");
  }
  return {
    authorizationEndpoint: doc.authorization_endpoint,
    tokenEndpoint: doc.token_endpoint,
  };
}

function getDefaultRedirectUri(): string {
  return `${window.location.origin}/`;
}

export async function startOidcSignIn(
  input: StartOidcSignInInput,
  deps: {
    fetch?: typeof fetch;
    navigate?: (url: string) => void;
    redirectUri?: string;
    now?: () => number;
  } = {},
): Promise<void> {
  if (typeof window === "undefined" || typeof window.sessionStorage === "undefined") {
    throw new Error("OIDC browser sign-in requires a browser environment.");
  }

  const fetchImpl = deps.fetch ?? globalThis.fetch;
  const now = deps.now ?? (() => Date.now());
  const issuer = normalizeOidcIssuer(input.issuer);
  const clientId = input.clientId.trim();
  const scopes = input.scopes && input.scopes.length > 0 ? [...input.scopes] : [...DEFAULT_SCOPES];
  const { authorizationEndpoint, tokenEndpoint } = await discoverOidcEndpoints(issuer, fetchImpl);

  const state = generateRandomBase64Url(24);
  const codeVerifier = generateRandomBase64Url(48);
  const codeChallenge = await computePkceChallenge(codeVerifier);
  const redirectUri = deps.redirectUri ?? getDefaultRedirectUri();

  const tx: PendingPkceTransaction = {
    state,
    codeVerifier,
    redirectUri,
    issuer,
    clientId,
    ...(input.audience ? { audience: input.audience } : {}),
    scopes,
    ...(input.wsTicketPath ? { wsTicketPath: input.wsTicketPath } : {}),
    tokenEndpoint,
    authorizationEndpoint,
    createdAt: now(),
    ...(input.pendingHost ? { pendingHost: input.pendingHost } : {}),
  };

  window.sessionStorage.setItem(PENDING_TX_STORAGE_KEY, JSON.stringify(tx));

  const authUrl = new URL(authorizationEndpoint);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", scopes.join(" "));
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const navigate = deps.navigate ?? ((url: string) => window.location.assign(url));
  navigate(authUrl.toString());
}

function readPendingTransaction(): PendingPkceTransaction | null {
  try {
    const raw = window.sessionStorage.getItem(PENDING_TX_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as PendingPkceTransaction;
    if (!parsed || typeof parsed.state !== "string" || typeof parsed.codeVerifier !== "string") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

const OIDC_CALLBACK_QUERY_KEYS = [
  "code",
  "state",
  "session_state",
  "iss",
  "error",
  "error_description",
] as const;

function stripOidcParamsFromCurrentUrl(): void {
  try {
    const url = new URL(window.location.href);
    let mutated = false;
    for (const key of OIDC_CALLBACK_QUERY_KEYS) {
      if (url.searchParams.has(key)) {
        url.searchParams.delete(key);
        mutated = true;
      }
    }
    if (!mutated) return;
    const cleanUrl = `${url.pathname}${url.search}${url.hash}`;
    // Preserve window.history.state so Expo Router's history tracking stays intact.
    window.history.replaceState(window.history.state, "", cleanUrl);
  } catch {
    // Ignore history API failures in restricted contexts.
  }
}

async function parseTokenErrorDetail(response: Response): Promise<string> {
  const fallback = `Token exchange failed (HTTP ${response.status})`;
  try {
    const errBody = (await response.json()) as {
      error?: unknown;
      error_description?: unknown;
    };
    if (typeof errBody.error_description === "string" && errBody.error_description.trim()) {
      return errBody.error_description.trim();
    }
    if (typeof errBody.error === "string" && errBody.error.trim()) {
      return errBody.error.trim();
    }
  } catch {
    // Ignore non-JSON error bodies.
  }
  return fallback;
}

async function exchangeAuthorizationCode(input: {
  tx: PendingPkceTransaction;
  code: string;
  fetchImpl: typeof fetch;
  sessionStore: OidcSessionStore;
  now: () => number;
}): Promise<OidcCallbackResult> {
  const { tx, code, fetchImpl, sessionStore, now } = input;
  const pendingHostField = tx.pendingHost ? { pendingHost: tx.pendingHost } : {};
  try {
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: tx.clientId,
      code,
      redirect_uri: tx.redirectUri,
      code_verifier: tx.codeVerifier,
    });
    const response = await fetchImpl(tx.tokenEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: form.toString(),
    });
    if (!response.ok) {
      return { ok: false, error: await parseTokenErrorDetail(response), ...pendingHostField };
    }

    const tokenBody = (await response.json()) as OidcTokenEndpointResponse;
    const selected = selectBearerJwtFromTokenResponse(tokenBody, tx.audience ?? tx.clientId, now());
    if (!selected) {
      return {
        ok: false,
        error: "Identity provider did not return a usable token.",
        ...pendingHostField,
      };
    }

    await sessionStore.saveSession({
      issuer: tx.issuer,
      clientId: tx.clientId,
      ...(tx.audience ? { audience: tx.audience } : {}),
      scopes: tx.scopes,
      token: selected.token,
      ...(selected.accessToken ? { accessToken: selected.accessToken } : {}),
      ...(selected.idToken ? { idToken: selected.idToken } : {}),
      ...(selected.refreshToken ? { refreshToken: selected.refreshToken } : {}),
      expiresAt: selected.expiresAt,
      tokenEndpoint: tx.tokenEndpoint,
      authorizationEndpoint: tx.authorizationEndpoint,
      ...(selected.subject ? { subject: selected.subject } : {}),
      ...(selected.email ? { email: selected.email } : {}),
      updatedAt: now(),
    });

    const oidc: HostOidcConfig = {
      issuer: tx.issuer,
      clientId: tx.clientId,
      ...(tx.audience ? { audience: tx.audience } : {}),
      ...(tx.scopes.length > 0 ? { scopes: [...tx.scopes] } : {}),
      ...(tx.wsTicketPath ? { wsTicketPath: tx.wsTicketPath } : {}),
    };
    return { ok: true, oidc, ...pendingHostField };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      ...pendingHostField,
    };
  }
}

export async function consumeOidcCallbackIfPresent(
  deps: {
    fetch?: typeof fetch;
    sessionStore?: OidcSessionStore;
    now?: () => number;
  } = {},
): Promise<OidcCallbackResult | null> {
  if (typeof window === "undefined" || typeof window.sessionStorage === "undefined") {
    return null;
  }

  const callbackParams = readOidcCallbackParamsFromWindow() ?? capturedCallbackParams;
  capturedCallbackParams = null;
  if (!callbackParams) return null;

  const { code, state, error, errorDescription } = callbackParams;
  if (!code && !error) return null;

  const tx = readPendingTransaction();
  if (!tx || state !== tx.state) return null;

  window.sessionStorage.removeItem(PENDING_TX_STORAGE_KEY);
  stripOidcParamsFromCurrentUrl();

  const now = deps.now ?? (() => Date.now());
  const pendingHostField = tx.pendingHost ? { pendingHost: tx.pendingHost } : {};
  if (error) {
    return { ok: false, error: errorDescription || error, ...pendingHostField };
  }
  if (now() - tx.createdAt > PENDING_TX_TTL_MS) {
    return { ok: false, error: "Sign-in request expired. Please try again.", ...pendingHostField };
  }

  return exchangeAuthorizationCode({
    tx,
    code: code!,
    fetchImpl: deps.fetch ?? globalThis.fetch,
    sessionStore: deps.sessionStore ?? defaultOidcSessionStore,
    now,
  });
}
