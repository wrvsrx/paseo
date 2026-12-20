import { describe, expect, it, vi } from "vitest";
import {
  OidcSessionStore,
  selectBearerJwtFromTokenResponse,
  type OidcSessionStorage,
} from "./oidc-store";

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

function abortablePendingResponse(signal?: AbortSignal | null): Promise<Response> {
  return new Promise<Response>((_resolve, reject) => {
    signal?.addEventListener("abort", () => {
      reject(signal.reason ?? new Error("aborted"));
    });
  });
}

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${header}.${body}.sig`;
}

describe("selectBearerJwtFromTokenResponse", () => {
  it("prefers id_token when access_token is opaque and id_token audience matches", () => {
    const exp = Math.floor(Date.now() / 1000) + 600;
    const idToken = makeFakeJwt({ aud: "paseo", sub: "alice", email: "alice@example.com", exp });
    const selected = selectBearerJwtFromTokenResponse(
      {
        access_token: "opaque-token-without-dots",
        id_token: idToken,
        refresh_token: "rt-1",
      },
      "paseo",
    );
    expect(selected).toMatchObject({
      token: idToken,
      refreshToken: "rt-1",
      subject: "alice",
      email: "alice@example.com",
      expiresAt: exp * 1000,
    });
  });

  it("prefers JWT access_token when its audience matches expectedAudience", () => {
    const exp = Math.floor(Date.now() / 1000) + 600;
    const accessJwt = makeFakeJwt({ aud: ["paseo-api"], sub: "alice", exp });
    const idJwt = makeFakeJwt({ aud: "paseo-web", sub: "alice", exp });
    const selected = selectBearerJwtFromTokenResponse(
      { access_token: accessJwt, id_token: idJwt },
      "paseo-api",
    );
    expect(selected?.token).toBe(accessJwt);
  });
});

describe("OidcSessionStore", () => {
  const issuer = "https://idm.example.com/oauth2/openid/paseo";

  it("returns cached token while fresh and refreshes via refresh_token when near expiry", async () => {
    const store = new OidcSessionStore(createMemoryStorage());
    let now = 1_700_000_000_000;
    const initialToken = makeFakeJwt({
      aud: "paseo",
      sub: "alice",
      exp: Math.floor(now / 1000) + 300,
    });
    const refreshedToken = makeFakeJwt({
      aud: "paseo",
      sub: "alice",
      exp: Math.floor(now / 1000) + 900,
    });

    await store.saveSession({
      issuer,
      clientId: "paseo",
      scopes: ["openid", "email"],
      token: initialToken,
      refreshToken: "rt-initial",
      expiresAt: now + 300_000,
      tokenEndpoint: `${issuer}/token`,
      updatedAt: now,
    });

    const fetchMock = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          access_token: refreshedToken,
          refresh_token: "rt-rotated",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    // Fresh token returns without calling token endpoint.
    const cached = await store.getValidAccessToken({
      issuer,
      clientId: "paseo",
      fetch: fetchMock,
      now: () => now,
    });
    expect(cached?.token).toBe(initialToken);
    expect(fetchMock).not.toHaveBeenCalled();

    // Advance into refresh buffer (30s before expiry) and trigger two concurrent reads.
    now += 270_000;
    const [r1, r2] = await Promise.all([
      store.getValidAccessToken({ issuer, clientId: "paseo", fetch: fetchMock, now: () => now }),
      store.getValidAccessToken({ issuer, clientId: "paseo", fetch: fetchMock, now: () => now }),
    ]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(r1?.token).toBe(refreshedToken);
    expect(r2?.token).toBe(refreshedToken);
    expect((await store.getSession(issuer, "paseo"))?.refreshToken).toBe("rt-rotated");
  });

  it("clears stored session when refresh token is rejected with 400/401", async () => {
    const store = new OidcSessionStore(createMemoryStorage());
    const now = 1_700_000_000_000;
    await store.saveSession({
      issuer,
      clientId: "paseo",
      scopes: ["openid"],
      token: "expired",
      refreshToken: "rt-revoked",
      expiresAt: now - 10_000,
      tokenEndpoint: `${issuer}/token`,
      updatedAt: now - 100_000,
    });

    const fetchMock = vi.fn(
      async () => new Response("invalid_grant", { status: 400 }),
    ) as unknown as typeof fetch;
    const result = await store.getValidAccessToken({
      issuer,
      clientId: "paseo",
      fetch: fetchMock,
      now: () => now,
    });
    expect(result).toBeNull();
    expect(await store.getSession(issuer, "paseo")).toBeNull();
  });

  it("aborts a hung token refresh at timeoutMs and throws on transient failure when requested", async () => {
    vi.useFakeTimers();
    try {
      const store = new OidcSessionStore(createMemoryStorage());
      const now = 1_700_000_000_000;
      await store.saveSession({
        issuer,
        clientId: "paseo",
        scopes: ["openid"],
        token: "expired",
        refreshToken: "rt-live",
        expiresAt: now - 10_000,
        tokenEndpoint: `${issuer}/token`,
        updatedAt: now - 100_000,
      });

      const fetchMock = vi.fn((_url: string | URL | Request, init?: RequestInit) =>
        abortablePendingResponse(init?.signal),
      ) as unknown as typeof fetch;

      const promise = store.getValidAccessToken({
        issuer,
        clientId: "paseo",
        fetch: fetchMock,
        now: () => now,
        timeoutMs: 2_000,
        throwOnTransientError: true,
      });
      const expectation = expect(promise).rejects.toThrow("OIDC token refresh timed out (2000ms)");

      await vi.advanceTimersByTimeAsync(2_000);
      await expectation;
      // Session is kept intact for retry after a transient timeout.
      expect(await store.getSession(issuer, "paseo")).not.toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});
