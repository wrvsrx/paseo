import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { describe, expect, test, vi } from "vitest";
import { OidcJwtVerifier, type DaemonOidcAuthConfig } from "./oidc-verifier.js";

function toBase64Url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

function createSignedJwt(options: {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"];
  algorithm: "RS256" | "ES256" | "EdDSA";
}): string {
  const encodedHeader = toBase64Url(JSON.stringify(options.header));
  const encodedPayload = toBase64Url(JSON.stringify(options.payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  let signature: Buffer;
  if (options.algorithm === "EdDSA") {
    signature = cryptoSign(null, Buffer.from(signingInput, "utf8"), options.privateKey);
  } else if (options.algorithm === "ES256") {
    signature = cryptoSign("sha256", Buffer.from(signingInput, "utf8"), {
      key: options.privateKey,
      dsaEncoding: "ieee-p1363",
    });
  } else {
    signature = cryptoSign("sha256", Buffer.from(signingInput, "utf8"), options.privateKey);
  }

  return `${signingInput}.${signature.toString("base64url")}`;
}

function resolveFetchUrl(url: string | URL | Request): string {
  if (typeof url === "string") return url;
  if (url instanceof URL) return url.toString();
  return url.url;
}

function createMockOidcFetch(input: {
  issuer: string;
  jwksUri: string;
  getKeys: () => Array<Record<string, unknown>>;
}): { fetchImpl: typeof fetch; jwksFetchCount: () => number } {
  let jwksFetches = 0;
  const fetchImpl = vi.fn(async (url: string | URL | Request) => {
    const href = resolveFetchUrl(url);
    if (href === `${input.issuer}/.well-known/openid-configuration`) {
      return new Response(
        JSON.stringify({
          issuer: input.issuer,
          jwks_uri: input.jwksUri,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (href === input.jwksUri) {
      jwksFetches += 1;
      return new Response(JSON.stringify({ keys: input.getKeys() }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response("Not Found", { status: 404 });
  }) as unknown as typeof fetch;

  return { fetchImpl, jwksFetchCount: () => jwksFetches };
}

describe("OidcJwtVerifier", () => {
  const issuer = "https://idm.example.com/oauth2/openid/paseo";
  const jwksUri = "https://idm.example.com/oauth2/openid/paseo/public_key.jwk";

  test("verifies RS256, ES256, and EdDSA tokens and enforces allowlists", async () => {
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ed = generateKeyPairSync("ed25519");

    const rsaJwk = {
      ...(rsa.publicKey.export({ format: "jwk" }) as object),
      kid: "rsa-1",
      use: "sig",
    };
    const ecJwk = {
      ...(ec.publicKey.export({ format: "jwk" }) as object),
      kid: "ec-1",
      use: "sig",
    };
    const edJwk = {
      ...(ed.publicKey.export({ format: "jwk" }) as object),
      kid: "ed-1",
      use: "sig",
    };

    const { fetchImpl } = createMockOidcFetch({
      issuer,
      jwksUri,
      getKeys: () => [rsaJwk, ecJwk, edJwk],
    });

    const nowMs = 1_700_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const config: DaemonOidcAuthConfig = {
      enabled: true,
      issuer,
      clientId: "paseo",
      allowedEmails: ["Alice@Example.com"],
      allowedGroups: ["paseo-owners"],
    };
    const verifier = new OidcJwtVerifier({ config, fetch: fetchImpl, now: () => nowMs });

    const rsToken = createSignedJwt({
      header: { alg: "RS256", kid: "rsa-1", typ: "JWT" },
      payload: {
        iss: issuer,
        sub: "user-alice",
        aud: "paseo",
        exp: nowSec + 300,
        email: "alice@example.com",
        email_verified: true,
      },
      privateKey: rsa.privateKey,
      algorithm: "RS256",
    });
    const rsResult = await verifier.verifyToken(rsToken);
    expect(rsResult).toEqual({
      ok: true,
      identity: {
        principalId: "oidc:user-alice",
        subject: "user-alice",
        issuer,
        email: "alice@example.com",
        expiresAt: (nowSec + 300) * 1000,
      },
    });

    const esToken = createSignedJwt({
      header: { alg: "ES256", kid: "ec-1", typ: "JWT" },
      payload: {
        iss: issuer,
        sub: "user-bob",
        aud: ["other", "paseo"],
        exp: nowSec + 600,
        groups: ["paseo-owners"],
      },
      privateKey: ec.privateKey,
      algorithm: "ES256",
    });
    const esResult = await verifier.verifyToken(esToken);
    expect(esResult.ok).toBe(true);
    if (esResult.ok) {
      expect(esResult.identity.subject).toBe("user-bob");
      expect(esResult.identity.groups).toEqual(["paseo-owners"]);
    }

    const edToken = createSignedJwt({
      header: { alg: "EdDSA", kid: "ed-1", typ: "JWT" },
      payload: {
        iss: issuer,
        sub: "user-ed",
        aud: "paseo",
        exp: nowSec + 120,
        email: "alice@example.com",
      },
      privateKey: ed.privateKey,
      algorithm: "EdDSA",
    });
    const edResult = await verifier.verifyToken(edToken);
    expect(edResult.ok).toBe(true);
  });

  test("rejects alg:none, expired tokens, wrong issuer/audience, unverified email, and unauthorized subjects", async () => {
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ecJwk = {
      ...(ec.publicKey.export({ format: "jwk" }) as object),
      kid: "ec-1",
      use: "sig",
    };
    const { fetchImpl } = createMockOidcFetch({
      issuer,
      jwksUri,
      getKeys: () => [ecJwk],
    });

    const nowMs = 1_700_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const verifier = new OidcJwtVerifier({
      config: {
        enabled: true,
        issuer,
        clientId: "paseo",
        allowedEmails: ["alice@example.com"],
        clockSkewSeconds: 10,
      },
      fetch: fetchImpl,
      now: () => nowMs,
    });

    // alg: none
    const noneToken = `${toBase64Url(JSON.stringify({ alg: "none" }))}.${toBase64Url(
      JSON.stringify({
        iss: issuer,
        sub: "alice",
        aud: "paseo",
        exp: nowSec + 300,
        email: "alice@example.com",
      }),
    )}.`;
    expect(await verifier.verifyToken(noneToken)).toMatchObject({ ok: false, reason: "invalid" });

    // expired
    const expiredToken = createSignedJwt({
      header: { alg: "ES256", kid: "ec-1" },
      payload: {
        iss: issuer,
        sub: "alice",
        aud: "paseo",
        exp: nowSec - 20,
        email: "alice@example.com",
      },
      privateKey: ec.privateKey,
      algorithm: "ES256",
    });
    expect(await verifier.verifyToken(expiredToken)).toMatchObject({
      ok: false,
      reason: "expired",
    });

    // wrong audience
    const wrongAudToken = createSignedJwt({
      header: { alg: "ES256", kid: "ec-1" },
      payload: {
        iss: issuer,
        sub: "alice",
        aud: "wrong-client",
        exp: nowSec + 300,
        email: "alice@example.com",
      },
      privateKey: ec.privateKey,
      algorithm: "ES256",
    });
    expect(await verifier.verifyToken(wrongAudToken)).toMatchObject({
      ok: false,
      reason: "invalid",
    });

    // email_verified: false
    const unverifiedEmailToken = createSignedJwt({
      header: { alg: "ES256", kid: "ec-1" },
      payload: {
        iss: issuer,
        sub: "alice",
        aud: "paseo",
        exp: nowSec + 300,
        email: "alice@example.com",
        email_verified: false,
      },
      privateKey: ec.privateKey,
      algorithm: "ES256",
    });
    expect(await verifier.verifyToken(unverifiedEmailToken)).toMatchObject({
      ok: false,
      reason: "unauthorized",
    });

    // unauthorized email
    const unauthorizedToken = createSignedJwt({
      header: { alg: "ES256", kid: "ec-1" },
      payload: {
        iss: issuer,
        sub: "mallory",
        aud: "paseo",
        exp: nowSec + 300,
        email: "mallory@example.com",
        email_verified: true,
      },
      privateKey: ec.privateKey,
      algorithm: "ES256",
    });
    expect(await verifier.verifyToken(unauthorizedToken)).toMatchObject({
      ok: false,
      reason: "unauthorized",
    });
  });

  test("refetches JWKS on unknown kid rotation", async () => {
    const key1 = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const key2 = generateKeyPairSync("ec", { namedCurve: "P-256" });
    let activeKeys = [
      { ...(key1.publicKey.export({ format: "jwk" }) as object), kid: "k1", use: "sig" },
    ];

    const { fetchImpl, jwksFetchCount } = createMockOidcFetch({
      issuer,
      jwksUri,
      getKeys: () => activeKeys,
    });

    let nowMs = 1_700_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const verifier = new OidcJwtVerifier({
      config: {
        enabled: true,
        issuer,
        clientId: "paseo",
        allowedSubjects: ["alice"],
      },
      fetch: fetchImpl,
      now: () => nowMs,
    });

    const token1 = createSignedJwt({
      header: { alg: "ES256", kid: "k1" },
      payload: { iss: issuer, sub: "alice", aud: "paseo", exp: nowSec + 300 },
      privateKey: key1.privateKey,
      algorithm: "ES256",
    });
    expect((await verifier.verifyToken(token1)).ok).toBe(true);
    expect(jwksFetchCount()).toBe(1);

    // Rotate signing key and advance past forced refresh cooldown.
    activeKeys = [
      { ...(key2.publicKey.export({ format: "jwk" }) as object), kid: "k2", use: "sig" },
    ];
    nowMs += 15_000;

    const token2 = createSignedJwt({
      header: { alg: "ES256", kid: "k2" },
      payload: { iss: issuer, sub: "alice", aud: "paseo", exp: nowSec + 300 },
      privateKey: key2.privateKey,
      algorithm: "ES256",
    });
    expect((await verifier.verifyToken(token2)).ok).toBe(true);
    expect(jwksFetchCount()).toBe(2);
  });

  test("builds RFC 9728 protected resource metadata", () => {
    const verifier = new OidcJwtVerifier({
      config: {
        enabled: true,
        issuer: `${issuer}/`,
        clientId: "paseo-web",
        audience: "paseo-api",
        scopes: ["openid", "email", "groups"],
        allowedSubjects: ["alice"],
      },
    });
    const metadata = verifier.getProtectedResourceMetadata("https://paseo.pba.example.com:9162");
    expect(metadata).toEqual({
      resource: "https://paseo.pba.example.com:9162",
      authorization_servers: [issuer],
      scopes_supported: ["openid", "email", "groups"],
      bearer_methods_supported: ["header"],
      paseo_oidc: {
        issuer,
        client_id: "paseo-web",
        audience: "paseo-api",
        scopes: ["openid", "email", "groups"],
        ws_ticket_path: "/api/auth/ws-ticket",
      },
    });
  });
});
