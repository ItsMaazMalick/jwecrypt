import { describe, expect, it } from "vitest";

import { deriveUserKey } from "../src/core/deriveKey.js";

function masterKey(seed: number): Uint8Array {
  return new Uint8Array(32).fill(seed);
}

describe("deriveUserKey", () => {
  it("is deterministic for identical inputs", async () => {
    const a = await deriveUserKey({ masterKey: masterKey(1), userId: "user-1", keyVersion: 1 });
    const b = await deriveUserKey({ masterKey: masterKey(1), userId: "user-1", keyVersion: 1 });
    expect(a).toEqual(b);
  });

  it("produces a 32-byte key", async () => {
    const key = await deriveUserKey({ masterKey: masterKey(1), userId: "user-1", keyVersion: 1 });
    expect(key.length).toBe(32);
  });

  it("changes when userId changes", async () => {
    const a = await deriveUserKey({ masterKey: masterKey(1), userId: "user-1", keyVersion: 1 });
    const b = await deriveUserKey({ masterKey: masterKey(1), userId: "user-2", keyVersion: 1 });
    expect(a).not.toEqual(b);
  });

  it("changes when keyVersion changes", async () => {
    const a = await deriveUserKey({ masterKey: masterKey(1), userId: "user-1", keyVersion: 1 });
    const b = await deriveUserKey({ masterKey: masterKey(1), userId: "user-1", keyVersion: 2 });
    expect(a).not.toEqual(b);
  });

  it("changes when masterKey changes", async () => {
    const a = await deriveUserKey({ masterKey: masterKey(1), userId: "user-1", keyVersion: 1 });
    const b = await deriveUserKey({ masterKey: masterKey(2), userId: "user-1", keyVersion: 1 });
    expect(a).not.toEqual(b);
  });
});
