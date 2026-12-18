import { describe, expect, test } from "vitest";
import type { VerifiedOidcIdentity } from "./oidc-verifier.js";
import { OidcWsTicketStore } from "./ws-ticket-store.js";

describe("OidcWsTicketStore", () => {
  const makeIdentity = (expiresAt: number): VerifiedOidcIdentity => ({
    principalId: "oidc:https://idm.example.com:alice",
    subject: "alice",
    issuer: "https://idm.example.com",
    email: "alice@example.com",
    expiresAt,
  });

  test("issues single-use tickets and rejects replay", () => {
    let now = 1_000_000;
    const store = new OidcWsTicketStore({ ttlMs: 30_000, now: () => now });
    const identity = makeIdentity(now + 120_000);

    const issued = store.issue(identity);
    expect(issued).not.toBeNull();
    expect(issued!.expiresAt).toBe(now + 30_000);
    expect(store.size()).toBe(1);

    const first = store.consume(issued!.ticket);
    expect(first?.identity).toEqual(identity);
    expect(store.size()).toBe(0);

    // Replay must fail.
    expect(store.consume(issued!.ticket)).toBeNull();
  });

  test("caps ticket expiry by identity JWT expiry and expires past TTL", () => {
    let now = 1_000_000;
    const store = new OidcWsTicketStore({ ttlMs: 30_000, now: () => now });
    const identity = makeIdentity(now + 5_000);

    const issued = store.issue(identity);
    expect(issued?.expiresAt).toBe(now + 5_000);

    now += 5_001;
    expect(store.consume(issued!.ticket)).toBeNull();

    // Already-expired identity cannot issue a ticket.
    expect(store.issue(identity)).toBeNull();
  });

  test("evicts oldest ticket when maxTickets capacity is reached", () => {
    const now = 1_000_000;
    const store = new OidcWsTicketStore({ ttlMs: 30_000, maxTickets: 2, now: () => now });
    const identity = makeIdentity(now + 60_000);

    const t1 = store.issue(identity)!;
    const t2 = store.issue(identity)!;
    const t3 = store.issue(identity)!;

    expect(store.size()).toBe(2);
    expect(store.consume(t1.ticket)).toBeNull();
    expect(store.consume(t2.ticket)).not.toBeNull();
    expect(store.consume(t3.ticket)).not.toBeNull();
  });
});
