import {
  OIDC_PROTECTED_RESOURCE_PATH,
  OIDC_WS_TICKET_PATH,
  OidcProtectedResourceMetadataSchema,
  OidcWsTicketResponseSchema,
  oidcChallengeFromProtectedResource,
  type OidcAuthChallengeMetadata,
} from "@getpaseo/protocol/oidc-auth";

export type OidcWsTicketExchangeResult =
  | { readonly ok: true; readonly ticket: string; readonly expiresAt: number }
  | { readonly ok: false; readonly status: number; readonly message: string };

export function deriveHttpBaseUrlFromWebSocketUrl(wsUrl: string): string | null {
  try {
    const parsed = new URL(wsUrl);
    if (parsed.protocol === "ws:") {
      parsed.protocol = "http:";
    } else if (parsed.protocol === "wss:") {
      parsed.protocol = "https:";
    } else if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const strippedPath = parsed.pathname.replace(/\/ws\/?$/u, "").replace(/\/+$/u, "");
    return `${parsed.origin}${strippedPath}`;
  } catch {
    return null;
  }
}

export const DEFAULT_OIDC_FETCH_TIMEOUT_MS = 5_000;

function createTimedAbortSignal(
  timeoutMs: number,
  outerSignal?: AbortSignal,
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const onOuterAbort = () => {
    controller.abort(outerSignal?.reason ?? new Error("Aborted"));
  };
  if (outerSignal) {
    if (outerSignal.aborted) {
      onOuterAbort();
    } else {
      outerSignal.addEventListener("abort", onOuterAbort, { once: true });
    }
  }
  const timer = setTimeout(() => {
    controller.abort(new Error(`OIDC request timed out (${timeoutMs}ms)`));
  }, timeoutMs);
  (timer as unknown as { unref?: () => void }).unref?.();
  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      outerSignal?.removeEventListener("abort", onOuterAbort);
    },
  };
}

export async function discoverOidcProtectedResource(
  httpBaseUrl: string,
  fetchImpl: typeof fetch = globalThis.fetch,
  options?: { signal?: AbortSignal; timeoutMs?: number },
): Promise<OidcAuthChallengeMetadata | null> {
  if (typeof fetchImpl !== "function") {
    return null;
  }
  const normalizedBase = httpBaseUrl.replace(/\/+$/u, "");
  const { signal, cleanup } = createTimedAbortSignal(
    Math.max(1, options?.timeoutMs ?? DEFAULT_OIDC_FETCH_TIMEOUT_MS),
    options?.signal,
  );
  try {
    const response = await fetchImpl(`${normalizedBase}${OIDC_PROTECTED_RESOURCE_PATH}`, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal,
    });
    if (!response.ok) {
      return null;
    }
    const body = (await response.json()) as unknown;
    const parsed = OidcProtectedResourceMetadataSchema.safeParse(body);
    if (!parsed.success) {
      return null;
    }
    return oidcChallengeFromProtectedResource(parsed.data);
  } catch {
    return null;
  } finally {
    cleanup();
  }
}

export async function exchangeOidcWsTicket(input: {
  httpBaseUrl: string;
  accessToken: string;
  wsTicketPath?: string;
  fetch?: typeof fetch;
  signal?: AbortSignal;
  timeoutMs?: number;
}): Promise<OidcWsTicketExchangeResult> {
  const fetchImpl = input.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    return { ok: false, status: 0, message: "Fetch API is unavailable" };
  }
  const normalizedBase = input.httpBaseUrl.replace(/\/+$/u, "");
  const ticketPath = input.wsTicketPath?.startsWith("/") ? input.wsTicketPath : OIDC_WS_TICKET_PATH;
  const { signal, cleanup } = createTimedAbortSignal(
    Math.max(1, input.timeoutMs ?? DEFAULT_OIDC_FETCH_TIMEOUT_MS),
    input.signal,
  );

  try {
    const response = await fetchImpl(`${normalizedBase}${ticketPath}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${input.accessToken}`,
        Accept: "application/json",
      },
      signal,
    });
    if (!response.ok) {
      let message = `WS ticket exchange failed (${response.status})`;
      try {
        const errorBody = (await response.json()) as { error?: unknown };
        if (typeof errorBody.error === "string" && errorBody.error.trim().length > 0) {
          message = errorBody.error.trim();
        }
      } catch {
        // Ignore non-JSON error bodies.
      }
      return { ok: false, status: response.status, message };
    }
    const body = (await response.json()) as unknown;
    const parsed = OidcWsTicketResponseSchema.safeParse(body);
    if (!parsed.success) {
      return { ok: false, status: response.status, message: "Invalid WS ticket response" };
    }
    return {
      ok: true,
      ticket: parsed.data.ticket,
      expiresAt: parsed.data.expiresAt,
    };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      message: error instanceof Error ? error.message : String(error),
    };
  } finally {
    cleanup();
  }
}
