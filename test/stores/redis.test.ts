import { describe, expect, it, vi } from "vitest";

import { ConfigurationError, StoreError } from "../../src/core/errors.js";
import { RedisRestStore } from "../../src/stores/redis.js";
import { runStoreContractTests } from "./contract.js";
import { createFakeUpstash } from "./fakeUpstash.js";

const TOKEN = "test-token";

function makeStore(overrides: Partial<{ keyPrefix: string; requestTimeoutMs: number }> = {}) {
  const { fetchImpl } = createFakeUpstash(TOKEN);
  return new RedisRestStore({
    url: "https://fake-upstash.example.com",
    token: TOKEN,
    fetch: fetchImpl,
    ...overrides,
  });
}

runStoreContractTests("RedisRestStore", () => makeStore());

describe("RedisRestStore: construction validation", () => {
  it("rejects a non-https, non-loopback url", () => {
    expect(() => new RedisRestStore({ url: "http://redis.example.com", token: TOKEN })).toThrow(ConfigurationError);
  });

  it("accepts http:// against localhost (local dev)", () => {
    expect(() => new RedisRestStore({ url: "http://localhost:8080", token: TOKEN, fetch: vi.fn() })).not.toThrow();
  });

  it("accepts https://", () => {
    expect(() => new RedisRestStore({ url: "https://redis.example.com", token: TOKEN, fetch: vi.fn() })).not.toThrow();
  });

  it("rejects an empty token", () => {
    expect(() => new RedisRestStore({ url: "https://redis.example.com", token: "" })).toThrow(ConfigurationError);
  });

  it("rejects a malformed url", () => {
    expect(() => new RedisRestStore({ url: "not a url", token: TOKEN })).toThrow(ConfigurationError);
  });

  it("rejects an empty keyPrefix", () => {
    expect(() => new RedisRestStore({ url: "https://redis.example.com", token: TOKEN, keyPrefix: "" })).toThrow(
      ConfigurationError,
    );
  });
});

describe("RedisRestStore: transport behavior", () => {
  it("sends the bearer token on every request", async () => {
    const store = makeStore();
    // The fake server itself 401s on a wrong/missing token; a successful
    // call here proves the header was sent and matched.
    await expect(store.getCurrentKeyVersion("user-1")).resolves.toBe(1);
  });

  it("throws StoreError on an auth failure (wrong token)", async () => {
    const { fetchImpl } = createFakeUpstash("the-real-token");
    const store = new RedisRestStore({ url: "https://fake.example.com", token: "wrong-token", fetch: fetchImpl });
    await expect(store.getCurrentKeyVersion("user-1")).rejects.toBeInstanceOf(StoreError);
  });

  it("throws StoreError when the backend reports a per-command error inside a 200 response", async () => {
    // A malformed/rejected Redis command still comes back with HTTP 200 and
    // an {"error": "..."} body per the Upstash protocol — this must not be
    // swallowed just because the HTTP layer succeeded.
    const errorFetch: typeof globalThis.fetch = async () =>
      new Response(JSON.stringify({ error: "WRONGTYPE Operation against a key holding the wrong kind of value" }), {
        status: 200,
      });
    const store = new RedisRestStore({ url: "https://fake.example.com", token: TOKEN, fetch: errorFetch });
    await expect(store.getCurrentKeyVersion("user-1")).rejects.toBeInstanceOf(StoreError);
  });

  it("times out and throws StoreError when the backend never responds", async () => {
    const hangingFetch: typeof globalThis.fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        (init?.signal as AbortSignal | undefined)?.addEventListener("abort", () => {
          const err = new Error("aborted");
          err.name = "AbortError";
          reject(err);
        });
      });
    const store = new RedisRestStore({
      url: "https://fake.example.com",
      token: TOKEN,
      fetch: hangingFetch,
      requestTimeoutMs: 20,
    });
    await expect(store.getCurrentKeyVersion("user-1")).rejects.toBeInstanceOf(StoreError);
  });

  it("throws StoreError on a non-2xx response", async () => {
    const fetch500: typeof globalThis.fetch = async () => new Response("boom", { status: 500 });
    const store = new RedisRestStore({ url: "https://fake.example.com", token: TOKEN, fetch: fetch500 });
    await expect(store.getCurrentKeyVersion("user-1")).rejects.toBeInstanceOf(StoreError);
  });
});

describe("RedisRestStore: command-injection safety", () => {
  it("treats userId/jti containing redis-meaningful characters as opaque values, not command fragments", async () => {
    const store = makeStore();
    const trickyUserId = 'user/EXISTS/other:1 EX 999999"';

    await store.incrementKeyVersion(trickyUserId);
    expect(await store.getCurrentKeyVersion(trickyUserId)).toBe(2);
    // A completely unrelated key must be unaffected.
    expect(await store.getCurrentKeyVersion("unrelated-user")).toBe(1);
  });

  it("isolates keys by keyPrefix", async () => {
    const { fetchImpl } = createFakeUpstash(TOKEN);
    const storeA = new RedisRestStore({ url: "https://fake.example.com", token: TOKEN, fetch: fetchImpl, keyPrefix: "app-a:" });
    const storeB = new RedisRestStore({ url: "https://fake.example.com", token: TOKEN, fetch: fetchImpl, keyPrefix: "app-b:" });

    await storeA.incrementKeyVersion("user-1");
    expect(await storeA.getCurrentKeyVersion("user-1")).toBe(2);
    expect(await storeB.getCurrentKeyVersion("user-1")).toBe(1);
  });
});

describe("RedisRestStore: SessionStore", () => {
  it("records, lists, and removes sessions", async () => {
    const store = makeStore();
    const nowSeconds = Math.floor(Date.now() / 1000);

    await store.recordSession({ jti: "jti-1", userId: "user-1", issuedAtSeconds: nowSeconds, expiresAtSeconds: nowSeconds + 900 });
    await store.recordSession({ jti: "jti-2", userId: "user-1", issuedAtSeconds: nowSeconds, expiresAtSeconds: nowSeconds + 900 });
    await store.recordSession({ jti: "jti-3", userId: "user-2", issuedAtSeconds: nowSeconds, expiresAtSeconds: nowSeconds + 900 });

    const sessions = await store.listSessions("user-1");
    expect(sessions.map((s) => s.jti).sort()).toEqual(["jti-1", "jti-2"]);

    await store.removeSession("jti-1");
    expect((await store.listSessions("user-1")).map((s) => s.jti)).toEqual(["jti-2"]);
  });

  it("prunes a session from the per-user index once its own TTL has expired", async () => {
    const { fetchImpl, strings } = createFakeUpstash(TOKEN);
    const store = new RedisRestStore({ url: "https://fake.example.com", token: TOKEN, fetch: fetchImpl });
    const nowSeconds = Math.floor(Date.now() / 1000);

    await store.recordSession({ jti: "jti-expiring", userId: "user-1", issuedAtSeconds: nowSeconds, expiresAtSeconds: nowSeconds + 1 });
    // Simulate the session key having already expired in Redis (its own TTL
    // fired) while the per-user index set still references its jti.
    strings.delete("jwecrypt:session:jti-expiring");

    expect(await store.listSessions("user-1")).toEqual([]);
  });

  it("removeSession is idempotent for an already-gone session", async () => {
    const store = makeStore();
    await expect(store.removeSession("never-existed")).resolves.toBeUndefined();
  });
});
