import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { afterEach, describe, expect, test, vi } from "vitest";
import { WebSocket } from "ws";
import { CLIENT_CAPS } from "@getpaseo/protocol/client-capabilities";
import {
  OIDC_PROTECTED_RESOURCE_PATH,
  OIDC_WS_TICKET_PATH,
  buildWsTicketProtocol,
} from "@getpaseo/protocol/oidc-auth";
import { OidcJwtVerifier } from "./auth/oidc-verifier.js";
import { OidcWsTicketStore } from "./auth/ws-ticket-store.js";
import { createTestPaseoDaemon, type TestPaseoDaemon } from "./test-utils/index.js";

function toBase64Url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

function signEs256Jwt(
  privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"],
  payload: Record<string, unknown>,
  kid = "test-ec-1",
): string {
  const header = toBase64Url(JSON.stringify({ alg: "ES256", kid, typ: "JWT" }));
  const body = toBase64Url(JSON.stringify(payload));
  const sig = cryptoSign("sha256", Buffer.from(`${header}.${body}`, "utf8"), {
    key: privateKey,
    dsaEncoding: "ieee-p1363",
  }).toString("base64url");
  return `${header}.${body}.${sig}`;
}

function waitForClose(ws: WebSocket, timeoutMs = 5_000): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve({ code: 0, reason: "" });
      return;
    }
    const timer = setTimeout(() => reject(new Error("Timed out waiting for WS close")), timeoutMs);
    ws.once("close", (code, reason) => {
      clearTimeout(timer);
      resolve({ code, reason: reason.toString("utf8") });
    });
  });
}

function openRawWs(url: string, protocols?: string | string[]): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = protocols ? new WebSocket(url, protocols) : new WebSocket(url);
    ws.once("open", () => resolve(ws));
    ws.once("error", reject);
  });
}

function nextMessage(ws: WebSocket, timeoutMs = 5_000): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("Timed out waiting for WS message")),
      timeoutMs,
    );
    ws.once("message", (raw) => {
      clearTimeout(timer);
      resolve(JSON.parse(raw.toString("utf8")) as Record<string, unknown>);
    });
  });
}

describe("daemon OIDC direct authentication", () => {
  const daemons: TestPaseoDaemon[] = [];

  afterEach(async () => {
    while (daemons.length > 0) {
      const daemon = daemons.pop()!;
      await daemon.close();
    }
  });

  test("supports RFC 9728 discovery, WS ticket exchange, hello challenge, session refresh, and expiry enforcement", async () => {
    const issuer = "https://idm.example.com/oauth2/openid/paseo";
    const jwksUri = `${issuer}/public_key.jwk`;
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = {
      ...(ec.publicKey.export({ format: "jwk" }) as object),
      kid: "test-ec-1",
      use: "sig",
    };

    const mockFetch = vi.fn(async (url: string | URL | Request) => {
      let href: string;
      if (typeof url === "string") href = url;
      else if (url instanceof URL) href = url.toString();
      else href = url.url;
      if (href === `${issuer}/.well-known/openid-configuration`) {
        return new Response(JSON.stringify({ issuer, jwks_uri: jwksUri }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (href === jwksUri) {
        return new Response(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("Not Found", { status: 404 });
    }) as unknown as typeof fetch;

    const verifier = new OidcJwtVerifier({
      config: {
        enabled: true,
        issuer,
        clientId: "paseo",
        scopes: ["openid", "profile", "email"],
        allowedEmails: ["alice@example.com", "bob@example.com"],
      },
      fetch: mockFetch,
    });
    const ticketStore = new OidcWsTicketStore();

    const daemon = await createTestPaseoDaemon({
      relayEnabled: false,
      lazyTerminalWorker: true,
      auth: {
        oidc: { verifier, ticketStore },
      },
    });
    daemons.push(daemon);

    const httpBase = `http://127.0.0.1:${daemon.port}`;
    const wsUrl = `ws://127.0.0.1:${daemon.port}/ws`;

    // 1. Unauthenticated RFC 9728 protected resource discovery works.
    const metaRes = await fetch(`${httpBase}${OIDC_PROTECTED_RESOURCE_PATH}`);
    expect(metaRes.status).toBe(200);
    const metaBody = (await metaRes.json()) as {
      authorization_servers: string[];
      paseo_oidc: { issuer: string; client_id: string; ws_ticket_path: string };
    };
    expect(metaBody.authorization_servers).toEqual([issuer]);
    expect(metaBody.paseo_oidc).toMatchObject({
      issuer,
      client_id: "paseo",
      ws_ticket_path: OIDC_WS_TICKET_PATH,
    });

    // 2. HTTP endpoint rejects missing bearer with WWW-Authenticate resource_metadata.
    const unauthTicketRes = await fetch(`${httpBase}${OIDC_WS_TICKET_PATH}`, { method: "POST" });
    expect(unauthTicketRes.status).toBe(401);
    expect(unauthTicketRes.headers.get("www-authenticate")).toContain(OIDC_PROTECTED_RESOURCE_PATH);

    // 3. Unauthenticated WS hello receives hello.rejected with oidc metadata.
    const unauthWs = await openRawWs(wsUrl);
    const unauthClosePromise = waitForClose(unauthWs);
    const unauthMsgPromise = nextMessage(unauthWs);
    unauthWs.send(
      JSON.stringify({
        type: "hello",
        clientId: "unauth-web",
        clientType: "browser",
        protocolVersion: 1,
        capabilities: { [CLIENT_CAPS.evolvableHelloRejection]: true },
      }),
    );
    const rejectedFrame = await unauthMsgPromise;
    expect(rejectedFrame).toMatchObject({
      type: "hello.rejected",
      reason: "oidc_required",
      accepts: ["oidc"],
      oidc: {
        issuer,
        clientId: "paseo",
        wsTicketPath: OIDC_WS_TICKET_PATH,
      },
    });
    expect(await unauthClosePromise).toMatchObject({ code: 4401 });

    // 4. Valid OIDC JWT exchanges for single-use WS ticket and connects cleanly.
    const nowSec = Math.floor(Date.now() / 1000);
    const aliceToken1 = signEs256Jwt(ec.privateKey, {
      iss: issuer,
      sub: "sub-alice",
      aud: "paseo",
      exp: nowSec + 120,
      email: "alice@example.com",
      email_verified: true,
    });
    const ticketRes = await fetch(`${httpBase}${OIDC_WS_TICKET_PATH}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${aliceToken1}` },
    });
    expect(ticketRes.status).toBe(200);
    const ticketJson = (await ticketRes.json()) as { ticket: string; expiresAt: number };
    expect(ticketJson.ticket).toBeTruthy();

    const authedWs = await openRawWs(wsUrl, buildWsTicketProtocol(ticketJson.ticket));
    const serverInfoPromise = new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for server_info")), 5_000);
      const onMsg = (raw: WebSocket.RawData) => {
        const parsed = JSON.parse(raw.toString("utf8")) as {
          type: string;
          message?: { type: string; payload?: Record<string, unknown> };
        };
        if (parsed.type === "session" && parsed.message?.type === "status") {
          clearTimeout(timer);
          authedWs.off("message", onMsg);
          resolve(parsed.message.payload ?? {});
        }
      };
      authedWs.on("message", onMsg);
    });
    authedWs.send(
      JSON.stringify({
        type: "hello",
        clientId: "alice-web",
        clientType: "browser",
        protocolVersion: 1,
      }),
    );
    const serverInfo = await serverInfoPromise;
    expect(serverInfo).toMatchObject({
      status: "server_info",
      oidcConfigured: true,
      features: expect.objectContaining({ oidcAuth: true }),
    });

    // Replaying the same WS ticket must be rejected with 4401.
    const replayWs = new WebSocket(wsUrl, buildWsTicketProtocol(ticketJson.ticket));
    expect(await waitForClose(replayWs)).toMatchObject({ code: 4401 });

    // 5. In-band OIDC token refresh extends session expiry for the same subject.
    const aliceToken2 = signEs256Jwt(ec.privateKey, {
      iss: issuer,
      sub: "sub-alice",
      aud: "paseo",
      exp: nowSec + 600,
      email: "alice@example.com",
      email_verified: true,
    });
    const refreshOkPromise = new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("Timed out waiting for refresh response")),
        5_000,
      );
      const onMsg = (raw: WebSocket.RawData) => {
        const parsed = JSON.parse(raw.toString("utf8")) as {
          type: string;
          message?: { type: string; payload?: Record<string, unknown> };
        };
        if (
          parsed.type === "session" &&
          parsed.message?.type === "daemon.auth.oidc.refresh.response"
        ) {
          clearTimeout(timer);
          authedWs.off("message", onMsg);
          resolve(parsed.message.payload ?? {});
        }
      };
      authedWs.on("message", onMsg);
    });
    authedWs.send(
      JSON.stringify({
        type: "session",
        message: {
          type: "daemon.auth.oidc.refresh.request",
          requestId: "refresh-1",
          token: aliceToken2,
        },
      }),
    );
    expect(await refreshOkPromise).toEqual({
      requestId: "refresh-1",
      expiresAt: (nowSec + 600) * 1000,
    });

    // Refresh with a different subject must return rpc_error oidc_subject_mismatch.
    const bobToken = signEs256Jwt(ec.privateKey, {
      iss: issuer,
      sub: "sub-bob",
      aud: "paseo",
      exp: nowSec + 600,
      email: "bob@example.com",
      email_verified: true,
    });
    const mismatchPromise = new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for rpc_error")), 5_000);
      const onMsg = (raw: WebSocket.RawData) => {
        const parsed = JSON.parse(raw.toString("utf8")) as {
          type: string;
          message?: { type: string; payload?: Record<string, unknown> };
        };
        if (
          parsed.type === "session" &&
          parsed.message?.type === "rpc_error" &&
          parsed.message.payload?.requestId === "refresh-2"
        ) {
          clearTimeout(timer);
          authedWs.off("message", onMsg);
          resolve(parsed.message.payload);
        }
      };
      authedWs.on("message", onMsg);
    });
    authedWs.send(
      JSON.stringify({
        type: "session",
        message: {
          type: "daemon.auth.oidc.refresh.request",
          requestId: "refresh-2",
          token: bobToken,
        },
      }),
    );
    expect(await mismatchPromise).toMatchObject({
      requestId: "refresh-2",
      code: "oidc_subject_mismatch",
    });

    // 6. Expiry enforcement closes the socket with 4401 when the OIDC token expires.
    const shortLivedToken = signEs256Jwt(ec.privateKey, {
      iss: issuer,
      sub: "sub-alice",
      aud: "paseo",
      exp: Math.floor(Date.now() / 1000) + 1,
      email: "alice@example.com",
      email_verified: true,
    });
    const shortRefreshPromise = new Promise<void>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("Timed out waiting for short refresh")),
        5_000,
      );
      const onMsg = (raw: WebSocket.RawData) => {
        const parsed = JSON.parse(raw.toString("utf8")) as {
          type: string;
          message?: { type: string; payload?: { requestId?: string } };
        };
        if (
          parsed.type === "session" &&
          parsed.message?.type === "daemon.auth.oidc.refresh.response" &&
          parsed.message.payload?.requestId === "refresh-short"
        ) {
          clearTimeout(timer);
          authedWs.off("message", onMsg);
          resolve();
        }
      };
      authedWs.on("message", onMsg);
    });
    authedWs.send(
      JSON.stringify({
        type: "session",
        message: {
          type: "daemon.auth.oidc.refresh.request",
          requestId: "refresh-short",
          token: shortLivedToken,
        },
      }),
    );
    await shortRefreshPromise;

    const expireClosePromise = waitForClose(authedWs);
    await new Promise((resolve) => setTimeout(resolve, 1_150));
    authedWs.send(
      JSON.stringify({
        type: "session",
        message: {
          type: "daemon.get_status.request",
          requestId: "after-expiry",
        },
      }),
    );
    expect(await expireClosePromise).toMatchObject({
      code: 4401,
      reason: "OIDC session expired",
    });
  });

  test("returns 404 for OIDC discovery when OIDC is not configured", async () => {
    const daemon = await createTestPaseoDaemon({
      relayEnabled: false,
      lazyTerminalWorker: true,
    });
    daemons.push(daemon);
    const res = await fetch(`http://127.0.0.1:${daemon.port}${OIDC_PROTECTED_RESOURCE_PATH}`);
    expect(res.status).toBe(404);
  });
});
