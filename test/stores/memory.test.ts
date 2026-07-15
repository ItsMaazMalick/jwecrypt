import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { InMemoryStore } from "../../src/stores/memory.js";
import { runStoreContractTests } from "./contract.js";

runStoreContractTests("InMemoryStore", () => new InMemoryStore());

describe("InMemoryStore: bounded memory over a long-lived process", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("prunes expired revocations instead of accumulating them forever", async () => {
    const store = new InMemoryStore();

    // Simulate steady revocation traffic with a short TTL, none of which get
    // checked again after they expire (the realistic case: the underlying
    // token's own exp would reject it before anyone re-presents that jti).
    for (let i = 0; i < 50; i++) {
      await store.revoke(`jti-${i}`, 60);
    }
    expect(store.diagnostics.trackedRevocations).toBe(50);

    vi.advanceTimersByTime(61_000);

    // Nothing has queried isRevoked() for any of the old jtis — pruning must
    // happen as a side effect of the *next* revoke() call, not require it.
    await store.revoke("jti-fresh", 60);

    expect(store.diagnostics.trackedRevocations).toBe(1);
  });

  it("never prunes a still-valid (non-expired) revocation", async () => {
    const store = new InMemoryStore();

    await store.revoke("jti-long-lived", 3600);
    await store.revoke("jti-short-lived", 1);

    vi.advanceTimersByTime(2_000); // short-lived has expired, long-lived has not
    await store.revoke("jti-trigger-sweep", 60);

    expect(await store.isRevoked("jti-long-lived")).toBe(true);
    expect(await store.isRevoked("jti-short-lived")).toBe(false);
  });

  it("does not track key versions for users who were never revoked", async () => {
    const store = new InMemoryStore();
    await store.getCurrentKeyVersion("user-1"); // read-only, defaults to 1
    expect(store.diagnostics.trackedKeyVersions).toBe(0);

    await store.incrementKeyVersion("user-1");
    expect(store.diagnostics.trackedKeyVersions).toBe(1);
  });
});
