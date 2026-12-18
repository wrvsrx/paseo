import { randomBytes } from "node:crypto";
import type { VerifiedOidcIdentity } from "./oidc-verifier.js";

export interface IssuedOidcWsTicket {
  readonly ticket: string;
  readonly expiresAt: number;
}

export interface ConsumedOidcWsTicket {
  readonly identity: VerifiedOidcIdentity;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

const DEFAULT_TICKET_TTL_MS = 30_000;
const DEFAULT_MAX_TICKETS = 256;

export class OidcWsTicketStore {
  private readonly tickets = new Map<string, ConsumedOidcWsTicket>();
  private readonly ttlMs: number;
  private readonly maxTickets: number;
  private readonly now: () => number;

  constructor(options?: { ttlMs?: number; maxTickets?: number; now?: () => number }) {
    this.ttlMs = options?.ttlMs ?? DEFAULT_TICKET_TTL_MS;
    this.maxTickets = options?.maxTickets ?? DEFAULT_MAX_TICKETS;
    this.now = options?.now ?? (() => Date.now());
  }

  public issue(identity: VerifiedOidcIdentity): IssuedOidcWsTicket | null {
    const now = this.now();
    this.pruneExpired(now);

    const expiresAt = Math.min(now + this.ttlMs, identity.expiresAt);
    if (expiresAt <= now) {
      return null;
    }

    if (this.tickets.size >= this.maxTickets) {
      const oldestKey = this.tickets.keys().next().value;
      if (oldestKey !== undefined) {
        this.tickets.delete(oldestKey);
      }
    }

    const ticket = randomBytes(32).toString("base64url");
    this.tickets.set(ticket, {
      identity,
      issuedAt: now,
      expiresAt,
    });
    return { ticket, expiresAt };
  }

  public consume(ticket: string): ConsumedOidcWsTicket | null {
    const now = this.now();
    this.pruneExpired(now);
    const trimmed = ticket.trim();
    if (!trimmed) {
      return null;
    }
    const entry = this.tickets.get(trimmed);
    if (!entry) {
      return null;
    }
    this.tickets.delete(trimmed);
    if (now > entry.expiresAt || now > entry.identity.expiresAt) {
      return null;
    }
    return entry;
  }

  public size(): number {
    this.pruneExpired(this.now());
    return this.tickets.size;
  }

  private pruneExpired(now: number): void {
    for (const [ticket, entry] of this.tickets) {
      if (now > entry.expiresAt || now > entry.identity.expiresAt) {
        this.tickets.delete(ticket);
      }
    }
  }
}
