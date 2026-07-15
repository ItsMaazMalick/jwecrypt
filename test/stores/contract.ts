import { describe, expect, it } from "vitest";

import type { KeyVersionStore, RevocationStore } from "../../src/stores/types.js";

/**
 * Shared contract test suite for any KeyVersionStore + RevocationStore
 * implementation. Run this against InMemoryStore here, and reuse it against
 * any Redis/Postgres/etc. adapter to confirm it honors the documented
 * interface contracts in src/stores/types.ts.
 */
export function runStoreContractTests(name: string, makeStore: () => KeyVersionStore & RevocationStore): void {
  describe(`store contract: ${name}`, () => {
    it("getCurrentKeyVersion returns 1 for an unknown user", async () => {
      const store = makeStore();
      expect(await store.getCurrentKeyVersion("never-seen")).toBe(1);
    });

    it("incrementKeyVersion increments from the implicit default of 1", async () => {
      const store = makeStore();
      expect(await store.incrementKeyVersion("user-1")).toBe(2);
      expect(await store.getCurrentKeyVersion("user-1")).toBe(2);
    });

    it("incrementKeyVersion only affects the targeted user", async () => {
      const store = makeStore();
      await store.incrementKeyVersion("user-1");
      expect(await store.getCurrentKeyVersion("user-2")).toBe(1);
    });

    it("isRevoked returns false for an unknown jti", async () => {
      const store = makeStore();
      expect(await store.isRevoked("never-seen")).toBe(false);
    });

    it("isRevoked returns true after revoke", async () => {
      const store = makeStore();
      await store.revoke("jti-1", 60);
      expect(await store.isRevoked("jti-1")).toBe(true);
    });

    it("revoke is idempotent", async () => {
      const store = makeStore();
      await store.revoke("jti-1", 60);
      await store.revoke("jti-1", 60);
      expect(await store.isRevoked("jti-1")).toBe(true);
    });
  });
}
