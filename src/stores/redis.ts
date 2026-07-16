import { ConfigurationError, StoreError } from "../core/errors.js";
import type { KeyVersionStore, RevocationStore, SessionMeta, SessionStore } from "./types.js";

/**
 * KeyVersionStore + RevocationStore + SessionStore backed by Redis over its
 * HTTP REST protocol (the Upstash REST API — also spoken by Vercel KV, and
 * by self-hosted Redis via the open-source "Serverless Redis HTTP" (SRH)
 * proxy in front of any standard Redis/Elasticache/Memorystore instance).
 *
 * This deliberately does NOT use a TCP Redis client (ioredis/node-redis):
 * edge runtimes (Cloudflare Workers, Vercel Edge Middleware, etc.) have no
 * raw TCP socket API at all, so a TCP client cannot work there regardless of
 * how it's configured. HTTP is the only transport that is simultaneously
 * edge-safe, serverless-safe, and ordinary-Node-safe — which is why this is
 * the one built into the package. It costs nothing extra: every request
 * goes through the platform's own `fetch`, so this adds zero npm
 * dependencies, matching the rest of jwecrypt.
 *
 * If you run long-lived Node servers (not edge/serverless) and already have
 * a TCP Redis client, you can instead implement KeyVersionStore/
 * RevocationStore/SessionStore directly against it — the interfaces are the
 * extension point either way (see stores/types.ts).
 */
export interface RedisRestStoreConfig {
  /** REST endpoint, e.g. `https://xxx.upstash.io`. Must be `https:`, unless the host is localhost/127.0.0.1/::1 (local dev only). */
  url: string;
  /** Bearer token for the REST endpoint. Never logged or included in thrown errors. */
  token: string;
  /** Prefix applied to every Redis key this store touches, so it can safely share a Redis instance with other data. Defaults to `"jwecrypt:"`. */
  keyPrefix?: string;
  /** Aborts a REST call that hasn't responded within this many milliseconds, so an unreachable/slow Redis can't hang every issue()/verify() call indefinitely. Defaults to 5000. */
  requestTimeoutMs?: number;
  /** Override for testing, or for runtimes where `fetch` isn't a global. Defaults to `globalThis.fetch`. */
  fetch?: typeof globalThis.fetch;
}

type RedisCommand = (string | number)[];
type RedisReply = { result: unknown } | { error: string };

const DEFAULT_KEY_PREFIX = "jwecrypt:";
const DEFAULT_TIMEOUT_MS = 5000;

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}

export class RedisRestStore implements KeyVersionStore, RevocationStore, SessionStore {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly keyPrefix: string;
  private readonly requestTimeoutMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(config: RedisRestStoreConfig) {
    let parsed: URL;
    try {
      parsed = new URL(config.url);
    } catch {
      throw new ConfigurationError("RedisRestStore `url` is not a valid URL.");
    }
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopbackHost(parsed.hostname))) {
      throw new ConfigurationError(
        "RedisRestStore `url` must use https:// (plain http:// is only allowed against localhost/127.0.0.1/::1 for local development) — " +
          "sending the bearer token and revocation data in cleartext over the network is a credential-leak and tampering risk.",
      );
    }
    if (!config.token) {
      throw new ConfigurationError("RedisRestStore `token` must be a non-empty string.");
    }
    if (config.keyPrefix !== undefined && config.keyPrefix.length === 0) {
      throw new ConfigurationError("RedisRestStore `keyPrefix` must not be an empty string.");
    }

    const fetchImpl = config.fetch ?? globalThis.fetch;
    if (typeof fetchImpl !== "function") {
      throw new ConfigurationError(
        "RedisRestStore requires a runtime that exposes global fetch (Node >=18, browsers, Deno, Bun, edge runtimes), or an explicit `fetch` override in config.",
      );
    }

    this.baseUrl = config.url.replace(/\/+$/, "");
    this.token = config.token;
    this.keyPrefix = config.keyPrefix ?? DEFAULT_KEY_PREFIX;
    this.requestTimeoutMs = config.requestTimeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = fetchImpl;
  }

  private key(...parts: string[]): string {
    return this.keyPrefix + parts.join(":");
  }

  /**
   * Sends commands as a JSON array body (`["SET", "key", "value"]`), never
   * as URL path segments (`/set/key/value`). This is a deliberate
   * command-injection defense: userId/jti are caller-supplied strings that
   * may contain "/", ":", or other characters, and jwecrypt does not
   * restrict their charset. Passed as discrete JSON array elements, Redis
   * receives them as opaque argument values no matter their content —
   * there is no path-parsing step that could reinterpret part of a value as
   * a different command or a different key.
   */
  private async exec(commands: RedisCommand[], options?: { atomic?: boolean }): Promise<RedisReply[]> {
    const path = commands.length === 1 ? "" : options?.atomic ? "/multi-exec" : "/pipeline";
    const body = commands.length === 1 ? commands[0] : commands;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.requestTimeoutMs);

    let response: Response;
    try {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        throw new StoreError(`Redis REST request timed out after ${this.requestTimeoutMs}ms.`);
      }
      throw new StoreError("Redis REST request failed (network error).");
    } finally {
      clearTimeout(timeout);
    }

    if (!response.ok) {
      throw new StoreError(`Redis REST request failed with status ${response.status}.`);
    }

    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw new StoreError("Redis REST response was not valid JSON.");
    }

    const replies = commands.length === 1 ? [parsed as RedisReply] : (parsed as RedisReply[]);
    if (!Array.isArray(replies) || replies.length !== commands.length) {
      throw new StoreError("Redis REST response shape did not match the request.");
    }
    for (const reply of replies) {
      if (reply && typeof reply === "object" && "error" in reply) {
        throw new StoreError(`Redis command failed: ${(reply as { error: string }).error}`);
      }
    }
    return replies;
  }

  private async single(command: RedisCommand): Promise<unknown> {
    const [reply] = await this.exec([command]);
    return (reply as { result: unknown }).result;
  }

  // --- KeyVersionStore ---------------------------------------------------
  //
  // Stored value is (keyVersion - 1), not keyVersion itself — a missing
  // Redis key and a stored "0" both mean "never incremented," which lines
  // up exactly with Redis INCR's own missing-key-starts-at-0 behavior. This
  // lets both getCurrentKeyVersion and incrementKeyVersion stay single
  // atomic Redis commands (GET / INCR) with no separate "initialize to 1"
  // step that could race under concurrent first-time callers.

  async getCurrentKeyVersion(userId: string): Promise<number> {
    const raw = await this.single(["GET", this.key("kv", userId)]);
    return raw === null ? 1 : Number(raw) + 1;
  }

  async incrementKeyVersion(userId: string): Promise<number> {
    const raw = await this.single(["INCR", this.key("kv", userId)]);
    return Number(raw) + 1;
  }

  // --- RevocationStore -----------------------------------------------------

  async isRevoked(jti: string): Promise<boolean> {
    const raw = await this.single(["EXISTS", this.key("revoked", jti)]);
    return raw === 1;
  }

  async revoke(jti: string, ttlSeconds: number): Promise<void> {
    // SET ... EX sets the value and TTL as one atomic command — a separate
    // SET followed by EXPIRE could leave a revocation permanently un-expiring
    // (or, worse, briefly un-revoked) if the process died between the two.
    const ttl = Math.max(1, Math.ceil(ttlSeconds));
    await this.single(["SET", this.key("revoked", jti), "1", "EX", ttl]);
  }

  // --- SessionStore (optional) ---------------------------------------------

  async recordSession(meta: SessionMeta): Promise<void> {
    const ttl = Math.max(1, Math.ceil(meta.expiresAtSeconds - Date.now() / 1000));
    await this.exec(
      [
        ["SET", this.key("session", meta.jti), JSON.stringify(meta), "EX", ttl],
        ["SADD", this.key("sessions", meta.userId), meta.jti],
      ],
      { atomic: true },
    );
  }

  async listSessions(userId: string): Promise<SessionMeta[]> {
    const indexKey = this.key("sessions", userId);
    const jtis = (await this.single(["SMEMBERS", indexKey])) as string[];
    if (jtis.length === 0) return [];

    const replies = await this.exec(jtis.map((jti): RedisCommand => ["GET", this.key("session", jti)]));

    const live: SessionMeta[] = [];
    const stale: string[] = [];
    jtis.forEach((jti, i) => {
      const raw = (replies[i] as { result: unknown }).result;
      if (typeof raw === "string") {
        live.push(JSON.parse(raw) as SessionMeta);
      } else {
        // The session key itself already expired via its own Redis TTL, but
        // its jti is still sitting in the per-user index (SADD has no TTL of
        // its own) — prune it now so the index doesn't grow without bound.
        stale.push(jti);
      }
    });

    if (stale.length > 0) {
      await this.single(["SREM", indexKey, ...stale]);
    }

    return live;
  }

  async removeSession(jti: string): Promise<void> {
    const raw = await this.single(["GET", this.key("session", jti)]);
    if (typeof raw !== "string") return; // already gone/expired — idempotent no-op

    const meta = JSON.parse(raw) as SessionMeta;
    await this.exec(
      [
        ["DEL", this.key("session", jti)],
        ["SREM", this.key("sessions", meta.userId), jti],
      ],
      { atomic: true },
    );
  }
}
