import { describe, expect, test, vi } from "vitest";
import { DaemonClientCore } from "./daemon-client-core.js";
import type { DaemonTransport, DaemonTransportFactory } from "./daemon-client-transport-types.js";
import {
  deriveHttpBaseUrlFromWebSocketUrl,
  discoverOidcProtectedResource,
  exchangeOidcWsTicket,
} from "./oidc-auth.js";

function pendingUntilAborted<T>(signal?: AbortSignal | null, onAbort?: () => void): Promise<T> {
  return new Promise<T>((_resolve, reject) => {
    signal?.addEventListener("abort", () => {
      onAbort?.();
      reject(signal.reason ?? new Error("aborted"));
    });
  });
}

function createFakeTransportFactory() {
  const sentFrames: Array<Record<string, unknown>> = [];
  const connectCalls: Array<{
    url: string;
    protocols?: string[];
    headers?: Record<string, string>;
  }> = [];
  let openHandler: (() => void) | null = null;
  let messageHandler: ((data: unknown) => void) | null = null;
  let closeHandler: ((event: unknown) => void) | null = null;

  const factory: DaemonTransportFactory = (options) => {
    connectCalls.push({
      url: options.url,
      protocols: options.protocols,
      headers: options.headers,
    });
    const transport: DaemonTransport = {
      send: (data) => {
        if (typeof data === "string") {
          sentFrames.push(JSON.parse(data) as Record<string, unknown>);
        }
      },
      close: (code, reason) => {
        closeHandler?.({ code, reason });
      },
      onOpen: (handler) => {
        openHandler = handler;
        return () => {
          openHandler = null;
        };
      },
      onMessage: (handler) => {
        messageHandler = handler;
        return () => {
          messageHandler = null;
        };
      },
      onClose: (handler) => {
        closeHandler = handler;
        return () => {
          closeHandler = null;
        };
      },
      onError: () => () => {},
    };
    queueMicrotask(() => openHandler?.());
    return transport;
  };

  return {
    factory,
    connectCalls,
    sentFrames,
    emitServerMessage: (msg: unknown) => messageHandler?.(JSON.stringify(msg)),
    emitClose: (code: number, reason: string) => closeHandler?.({ code, reason }),
  };
}

describe("client OIDC helpers and DaemonClientCore OIDC flow", () => {
  test("derives HTTP base URL from ws/wss URLs", () => {
    expect(deriveHttpBaseUrlFromWebSocketUrl("wss://paseo.pba.example.com:9162/ws")).toBe(
      "https://paseo.pba.example.com:9162",
    );
    expect(deriveHttpBaseUrlFromWebSocketUrl("ws://127.0.0.1:6767/ws")).toBe(
      "http://127.0.0.1:6767",
    );
    expect(deriveHttpBaseUrlFromWebSocketUrl("wss://example.com/prefix/ws")).toBe(
      "https://example.com/prefix",
    );
  });

  test("discovers RFC 9728 metadata and exchanges WS tickets", async () => {
    const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      const href = String(url);
      if (href.endsWith("/.well-known/oauth-protected-resource/api")) {
        return new Response(
          JSON.stringify({
            resource: "https://daemon.example.com",
            authorization_servers: ["https://idm.example.com/oauth2/openid/paseo"],
            scopes_supported: ["openid", "email"],
            bearer_methods_supported: ["header"],
            paseo_oidc: {
              issuer: "https://idm.example.com/oauth2/openid/paseo",
              client_id: "paseo",
              scopes: ["openid", "email"],
              ws_ticket_path: "/api/auth/ws-ticket",
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (href.endsWith("/api/auth/ws-ticket") && init?.method === "POST") {
        return new Response(
          JSON.stringify({ ticket: "ticket-xyz", expiresAt: Date.now() + 30_000 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const meta = await discoverOidcProtectedResource("https://daemon.example.com", fetchMock);
    expect(meta).toEqual({
      issuer: "https://idm.example.com/oauth2/openid/paseo",
      clientId: "paseo",
      scopes: ["openid", "email"],
      wsTicketPath: "/api/auth/ws-ticket",
    });

    const ticket = await exchangeOidcWsTicket({
      httpBaseUrl: "https://daemon.example.com",
      accessToken: "jwt-123",
      fetch: fetchMock,
    });
    expect(ticket).toMatchObject({ ok: true, ticket: "ticket-xyz" });
  });

  test("exchanges OIDC ticket before WS connect and refreshes proactively before expiry", async () => {
    vi.useFakeTimers();
    try {
      const fake = createFakeTransportFactory();
      const getAccessToken = vi
        .fn()
        .mockResolvedValueOnce({ token: "jwt-initial", expiresAt: Date.now() + 10_000 })
        .mockResolvedValueOnce({ token: "jwt-refreshed", expiresAt: Date.now() + 300_000 });

      const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
        const headers = init?.headers as Record<string, string>;
        expect(headers.Authorization).toBe("Bearer jwt-initial");
        return new Response(
          JSON.stringify({ ticket: "one-time-ticket", expiresAt: Date.now() + 30_000 }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }) as unknown as typeof fetch;

      const client = new DaemonClientCore({
        url: "wss://daemon.example.com/ws",
        clientId: "web-1",
        transportFactory: fake.factory,
        livenessHeartbeat: false,
        reconnect: { enabled: false },
        oidc: {
          getAccessToken,
          fetch: fetchMock,
        },
      });

      const connectPromise = client.connect();
      await vi.advanceTimersByTimeAsync(10);

      expect(fake.connectCalls).toHaveLength(1);
      expect(fake.connectCalls[0]?.protocols).toEqual(["paseo.ticket.one-time-ticket"]);

      // Complete handshake with server_info advertising oidcAuth.
      fake.emitServerMessage({
        type: "session",
        message: {
          type: "status",
          payload: {
            status: "server_info",
            serverId: "srv-1",
            hostname: "pba",
            version: "0.21.6",
            oidcConfigured: true,
            features: { oidcAuth: true },
          },
        },
      });
      await connectPromise;

      // Advance past half of the 10s TTL (5s) to trigger proactive refresh.
      await vi.advanceTimersByTimeAsync(5_500);
      const refreshFrame = fake.sentFrames.find(
        (frame) =>
          frame.type === "session" &&
          (frame.message as { type?: string } | undefined)?.type ===
            "daemon.auth.oidc.refresh.request",
      ) as { message: { requestId: string; token: string } } | undefined;

      expect(refreshFrame?.message.token).toBe("jwt-refreshed");
      expect(getAccessToken).toHaveBeenCalledWith({ forceRefresh: true });

      fake.emitServerMessage({
        type: "session",
        message: {
          type: "daemon.auth.oidc.refresh.response",
          payload: {
            requestId: refreshFrame!.message.requestId,
            expiresAt: Date.now() + 300_000,
          },
        },
      });
      await vi.advanceTimersByTimeAsync(10);

      await client.close();
    } finally {
      vi.useRealTimers();
    }
  });

  test("preserves hello.rejected oidc challenge metadata and halts reconnect", async () => {
    const fake = createFakeTransportFactory();
    const client = new DaemonClientCore({
      url: "wss://daemon.example.com/ws",
      clientId: "web-unauth",
      transportFactory: fake.factory,
      livenessHeartbeat: false,
      reconnect: { enabled: true },
    });

    const connectPromise = client.connect();
    await new Promise((resolve) => setTimeout(resolve, 10));

    fake.emitServerMessage({
      type: "hello.rejected",
      reason: "oidc_required",
      accepts: ["oidc"],
      oidc: {
        issuer: "https://idm.example.com/oauth2/openid/paseo",
        clientId: "paseo",
        scopes: ["openid", "email"],
        wsTicketPath: "/api/auth/ws-ticket",
      },
    });
    fake.emitClose(4401, "OIDC sign-in required");

    await expect(connectPromise).rejects.toThrow("OIDC sign-in required");
    expect(client.helloRejection).toEqual({
      reason: "oidc_required",
      accepts: ["oidc"],
      oidc: {
        issuer: "https://idm.example.com/oauth2/openid/paseo",
        clientId: "paseo",
        scopes: ["openid", "email"],
        wsTicketPath: "/api/auth/ws-ticket",
      },
    });
    await client.close();
  });

  test("aborts a hung ws-ticket fetch at timeout and retries instead of opening an unauthenticated socket", async () => {
    vi.useFakeTimers();
    try {
      const fake = createFakeTransportFactory();
      let fetchCalls = 0;
      const fetchMock = vi.fn((_url: string | URL | Request, init?: RequestInit) => {
        fetchCalls += 1;
        if (fetchCalls === 1) {
          return pendingUntilAborted<Response>(init?.signal);
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({ ticket: "recovered-ticket", expiresAt: Date.now() + 30_000 }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }) as unknown as typeof fetch;

      const client = new DaemonClientCore({
        url: "wss://daemon.example.com/ws",
        clientId: "web-retry",
        transportFactory: fake.factory,
        livenessHeartbeat: false,
        reconnect: { enabled: true, baseDelayMs: 500, maxDelayMs: 1_000 },
        oidc: {
          getAccessToken: vi.fn().mockResolvedValue({
            token: "jwt-initial",
            expiresAt: Date.now() + 300_000,
          }),
          fetch: fetchMock,
        },
      });

      const connectPromise = client.connect();
      // First attempt's ws-ticket fetch hangs and times out after 5_000 ms without opening a WS.
      await vi.advanceTimersByTimeAsync(5_000);
      expect(fake.connectCalls).toHaveLength(0);
      expect(client.helloRejection).toBeNull();

      // Reconnect fires after baseDelayMs (500ms) and succeeds with the recovered ticket.
      await vi.advanceTimersByTimeAsync(550);
      expect(fake.connectCalls).toHaveLength(1);
      expect(fake.connectCalls[0]?.protocols).toEqual(["paseo.ticket.recovered-ticket"]);

      fake.emitServerMessage({
        type: "session",
        message: {
          type: "status",
          payload: {
            status: "server_info",
            serverId: "srv-1",
            hostname: "pba",
            version: "0.21.6",
            oidcConfigured: true,
            features: { oidcAuth: true },
          },
        },
      });
      await connectPromise;
      await client.close();
    } finally {
      vi.useRealTimers();
    }
  });

  test("foreground stale-connect replacement aborts an in-flight OIDC token fetch", async () => {
    vi.useFakeTimers();
    try {
      const fake = createFakeTransportFactory();
      let abortedFirst = false;
      const markAborted = () => {
        abortedFirst = true;
      };
      let tokenCalls = 0;
      const getAccessToken = vi.fn((options?: { signal?: AbortSignal }) => {
        tokenCalls += 1;
        if (tokenCalls === 1) {
          return pendingUntilAborted<null>(options?.signal, markAborted);
        }
        return Promise.resolve({ token: "jwt-fresh", expiresAt: Date.now() + 300_000 });
      });
      const fetchMock = vi.fn(
        async () =>
          new Response(JSON.stringify({ ticket: "fresh-ticket", expiresAt: Date.now() + 30_000 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      ) as unknown as typeof fetch;

      const client = new DaemonClientCore({
        url: "wss://daemon.example.com/ws",
        clientId: "web-fg-oidc",
        transportFactory: fake.factory,
        livenessHeartbeat: false,
        reconnect: { enabled: true },
        oidc: {
          getAccessToken,
          fetch: fetchMock,
        },
      });

      const connectPromise = client.connect();
      await vi.advanceTimersByTimeAsync(2_100);
      expect(abortedFirst).toBe(false);

      client.ensureConnected({ verify: true });
      await vi.advanceTimersByTimeAsync(20);
      expect(abortedFirst).toBe(true);
      expect(fake.connectCalls).toHaveLength(1);
      expect(fake.connectCalls[0]?.protocols).toEqual(["paseo.ticket.fresh-ticket"]);

      fake.emitServerMessage({
        type: "session",
        message: {
          type: "status",
          payload: {
            status: "server_info",
            serverId: "srv-1",
            hostname: "pba",
            version: "0.21.6",
            oidcConfigured: true,
            features: { oidcAuth: true },
          },
        },
      });
      await connectPromise;
      await client.close();
    } finally {
      vi.useRealTimers();
    }
  });
});
