import { afterEach, describe, expect, it, vi } from "vitest";
import { consumeOidcCallbackIfPresent, startOidcSignIn } from "./oidc-pkce.web";
import { OidcSessionStore, type OidcSessionStorage } from "./oidc-store";

function createMemoryStorage(): OidcSessionStorage {
  const map = new Map<string, string>();
  return {
    getItem: async (key) => map.get(key) ?? null,
    setItem: async (key, value) => {
      map.set(key, value);
    },
    removeItem: async (key) => {
      map.delete(key);
    },
  };
}

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

describe("web OIDC PKCE flow", () => {
  const originalWindow = (globalThis as { window?: unknown }).window;

  afterEach(() => {
    if (originalWindow === undefined) {
      delete (globalThis as { window?: unknown }).window;
    } else {
      (globalThis as { window?: unknown }).window = originalWindow;
    }
  });

  it("starts PKCE sign-in and completes callback token exchange while preserving history state", async () => {
    const sessionData = new Map<string, string>();
    const historyState = { __expo_router_id: "entry-1" };
    let currentHref = "https://paseo.example.com/";
    const replaceState = vi.fn((_state: unknown, _title: string, nextUrl: string) => {
      currentHref = new URL(nextUrl, "https://paseo.example.com").toString();
    });

    (globalThis as { window?: unknown }).window = {
      location: {
        get origin() {
          return new URL(currentHref).origin;
        },
        get href() {
          return currentHref;
        },
        get search() {
          return new URL(currentHref).search;
        },
        assign: vi.fn(),
      },
      history: {
        state: historyState,
        replaceState,
      },
      sessionStorage: {
        getItem: (key: string) => sessionData.get(key) ?? null,
        setItem: (key: string, value: string) => sessionData.set(key, value),
        removeItem: (key: string) => sessionData.delete(key),
      },
    };

    const issuer = "https://idm.example.com/oauth2/openid/paseo";
    const exp = Math.floor(Date.now() / 1000) + 600;
    const issuedJwt = makeFakeJwt({
      aud: "paseo",
      sub: "sub-alice",
      email: "alice@example.com",
      exp,
    });

    const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      const href = String(url);
      if (href === `${issuer}/.well-known/openid-configuration`) {
        return new Response(
          JSON.stringify({
            issuer,
            authorization_endpoint: "https://idm.example.com/ui/oauth2",
            token_endpoint: "https://idm.example.com/oauth2/token",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (href === "https://idm.example.com/oauth2/token" && init?.method === "POST") {
        const params = new URLSearchParams(String(init.body));
        expect(params.get("grant_type")).toBe("authorization_code");
        expect(params.get("client_id")).toBe("paseo");
        expect(params.get("code")).toBe("auth-code-123");
        expect(params.get("code_verifier")).toBeTruthy();
        return new Response(
          JSON.stringify({
            access_token: issuedJwt,
            refresh_token: "rt-1",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    let navigatedUrl = "";
    await startOidcSignIn(
      {
        issuer,
        clientId: "paseo",
        scopes: ["openid", "email"],
        pendingHost: { endpoint: "paseo.pba.example.com:9162", useTls: true },
      },
      {
        fetch: fetchMock,
        navigate: (url) => {
          navigatedUrl = url;
        },
      },
    );

    const authUrl = new URL(navigatedUrl);
    expect(authUrl.origin + authUrl.pathname).toBe("https://idm.example.com/ui/oauth2");
    expect(authUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authUrl.searchParams.get("code_challenge")).toBeTruthy();
    expect(authUrl.searchParams.get("redirect_uri")).toBe("https://paseo.example.com/");
    const state = authUrl.searchParams.get("state")!;
    expect(state).toBeTruthy();

    // Simulate IdP redirect back with code + state.
    currentHref = `https://paseo.example.com/?code=auth-code-123&state=${encodeURIComponent(state)}`;
    const sessionStore = new OidcSessionStore(createMemoryStorage());
    const result = await consumeOidcCallbackIfPresent({
      fetch: fetchMock,
      sessionStore,
    });

    expect(result).toEqual({
      ok: true,
      oidc: {
        issuer,
        clientId: "paseo",
        scopes: ["openid", "email"],
      },
      pendingHost: { endpoint: "paseo.pba.example.com:9162", useTls: true },
    });
    expect(replaceState).toHaveBeenCalledWith(historyState, "", "/");
    const saved = await sessionStore.getSession(issuer, "paseo");
    expect(saved?.token).toBe(issuedJwt);
    expect(saved?.refreshToken).toBe("rt-1");
  });

  it("still completes callback captured at module load even if the router strips query params first", async () => {
    const sessionData = new Map<string, string>();
    const issuer = "https://idm.example.com";
    const exp = Math.floor(Date.now() / 1000) + 600;
    const issuedJwt = makeFakeJwt({ aud: "dormitory-paseo", sub: "wrvsrx", exp });
    sessionData.set(
      "paseo:oidc:pending-pkce:v1",
      JSON.stringify({
        state: "state-early-capture",
        codeVerifier: "verifier-early-capture",
        redirectUri: "https://paseo.example.com/",
        issuer,
        clientId: "dormitory-paseo",
        scopes: ["openid", "profile", "email"],
        tokenEndpoint: `${issuer}/oauth2/token`,
        authorizationEndpoint: `${issuer}/oauth2/authorize`,
        createdAt: Date.now(),
        pendingHost: { endpoint: "paseo.dormitory.example.com:9162", useTls: true },
      }),
    );

    let currentHref = "https://paseo.example.com/?code=early-code&state=state-early-capture";
    const replaceState = vi.fn();
    (globalThis as { window?: unknown }).window = {
      location: {
        get origin() {
          return new URL(currentHref).origin;
        },
        get href() {
          return currentHref;
        },
        get search() {
          return new URL(currentHref).search;
        },
        assign: vi.fn(),
      },
      history: {
        state: { __expo_router_id: "entry-2" },
        replaceState,
      },
      sessionStorage: {
        getItem: (key: string) => sessionData.get(key) ?? null,
        setItem: (key: string, value: string) => sessionData.set(key, value),
        removeItem: (key: string) => sessionData.delete(key),
      },
    };

    // Fresh module evaluation simulates landing on `/?code=...&state=...`.
    vi.resetModules();
    const freshWebPkce = await import("./oidc-pkce.web");

    // Simulate Expo Router redirecting to a saved host route and wiping search params
    // before HostRuntime calls consumeOidcCallbackIfPresent().
    currentHref = "https://paseo.example.com/h/srv-existing";

    const fetchMock = vi.fn(async (url: string | URL | Request) => {
      if (String(url) === `${issuer}/oauth2/token`) {
        return new Response(
          JSON.stringify({ access_token: issuedJwt, refresh_token: "rt-early" }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        );
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const sessionStore = new OidcSessionStore(createMemoryStorage());
    const result = await freshWebPkce.consumeOidcCallbackIfPresent({
      fetch: fetchMock,
      sessionStore,
    });

    expect(result).toEqual({
      ok: true,
      oidc: {
        issuer,
        clientId: "dormitory-paseo",
        scopes: ["openid", "profile", "email"],
      },
      pendingHost: { endpoint: "paseo.dormitory.example.com:9162", useTls: true },
    });
    expect(replaceState).not.toHaveBeenCalled();
    const saved = await sessionStore.getSession(issuer, "dormitory-paseo");
    expect(saved?.token).toBe(issuedJwt);
  });
});
