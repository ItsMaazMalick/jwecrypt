import { beforeEach, describe, expect, it } from "vitest";

import { createTokenService, type TokenService } from "../src/core/tokenService.js";
import { ConfigurationError, TokenExpiredError, TokenInvalidError } from "../src/core/errors.js";
import { InMemoryStore } from "../src/stores/memory.js";
import { generateMasterKey } from "../src/core/keygen.js";

describe("createTokenService: configuration", () => {
  it("throws ConfigurationError for a master key shorter than 32 bytes", () => {
    expect(() =>
      createTokenService({
        masterKeys: { v1: "dG9vc2hvcnQ=" }, // "tooshort" base64, well under 32 bytes
        currentMasterKeyId: "v1",
        store: new InMemoryStore(),
      }),
    ).toThrow(ConfigurationError);
  });

  it("throws ConfigurationError for master key material that is not valid base64", () => {
    expect(() =>
      createTokenService({
        masterKeys: { v1: "not-valid-base64-!!!" },
        currentMasterKeyId: "v1",
        store: new InMemoryStore(),
      }),
    ).toThrow(ConfigurationError);
  });

  it("throws ConfigurationError when currentMasterKeyId is not in masterKeys", () => {
    expect(() =>
      createTokenService({
        masterKeys: { v1: generateMasterKey() },
        currentMasterKeyId: "does-not-exist",
        store: new InMemoryStore(),
      }),
    ).toThrow(ConfigurationError);
  });
});

describe("createTokenService: issue/verify", () => {
  let tokens: TokenService;

  beforeEach(() => {
    tokens = createTokenService({
      masterKeys: { v1: generateMasterKey() },
      currentMasterKeyId: "v1",
      store: new InMemoryStore(),
      issuer: "test-suite",
    });
  });

  it("round-trips a payload", async () => {
    const token = await tokens.issue({ userId: "user-1", payload: { role: "admin" }, expiresIn: "15m" });
    const result = await tokens.verify(token);

    expect(result.userId).toBe("user-1");
    expect(result.payload["role"]).toBe("admin");
    expect(result.payload["sub"]).toBe("user-1");
  });

  it("produces a token that is not readable without the master key (no plaintext claims)", async () => {
    const token = await tokens.issue({ userId: "user-1", payload: { role: "admin", secret: "do-not-leak" } });
    expect(token).not.toContain("admin");
    expect(token).not.toContain("do-not-leak");
  });

  it("rejects an expired token", async () => {
    const token = await tokens.issue({ userId: "user-1", expiresIn: 1 });
    await new Promise((resolve) => setTimeout(resolve, 1100));
    await expect(tokens.verify(token)).rejects.toBeInstanceOf(TokenExpiredError);
  });

  it("clamps expiresIn to maxTtlSeconds", async () => {
    const shortLived = createTokenService({
      masterKeys: { v1: generateMasterKey() },
      currentMasterKeyId: "v1",
      store: new InMemoryStore(),
      maxTtlSeconds: 5,
    });
    const token = await shortLived.issue({ userId: "user-1", expiresIn: "1h" });
    const result = await shortLived.verify(token);
    expect(result.expiresAtSeconds - result.issuedAtSeconds).toBeLessThanOrEqual(5);
  });

  it("rejects a garbage string", async () => {
    await expect(tokens.verify("not-a-real-token")).rejects.toBeInstanceOf(TokenInvalidError);
  });
});

describe("createTokenService: master key rotation", () => {
  it("verifies tokens issued under a retired master key after rotation", async () => {
    const store = new InMemoryStore();
    const oldKey = generateMasterKey();
    const newKey = generateMasterKey();

    const before = createTokenService({
      masterKeys: { v1: oldKey },
      currentMasterKeyId: "v1",
      store,
    });
    const token = await before.issue({ userId: "user-1", payload: { role: "admin" } });

    const after = createTokenService({
      masterKeys: { v1: oldKey, v2: newKey },
      currentMasterKeyId: "v2",
      store,
    });

    const result = await after.verify(token);
    expect(result.payload["role"]).toBe("admin");

    const newToken = await after.issue({ userId: "user-1", payload: { role: "admin" } });
    expect(newToken).not.toBe(token);
    const newResult = await after.verify(newToken);
    expect(newResult.payload["role"]).toBe("admin");
  });

  it("rejects a token referencing an unknown master key id", async () => {
    const store = new InMemoryStore();
    const service = createTokenService({ masterKeys: { v1: generateMasterKey() }, currentMasterKeyId: "v1", store });
    const token = await service.issue({ userId: "user-1" });

    const otherService = createTokenService({
      masterKeys: { v2: generateMasterKey() },
      currentMasterKeyId: "v2",
      store,
    });

    await expect(otherService.verify(token)).rejects.toBeInstanceOf(TokenInvalidError);
  });
});
