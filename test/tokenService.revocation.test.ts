import { describe, expect, it } from "vitest";

import { createTokenService } from "../src/core/tokenService.js";
import { TokenRevokedError } from "../src/core/errors.js";
import { InMemoryStore } from "../src/stores/memory.js";
import { generateMasterKey } from "../src/core/keygen.js";

function makeService(store: InMemoryStore) {
  return createTokenService({
    masterKeys: { v1: generateMasterKey() },
    currentMasterKeyId: "v1",
    store,
  });
}

async function verifyAndCaptureRevocation(
  tokens: ReturnType<typeof makeService>,
  token: string,
): Promise<TokenRevokedError> {
  try {
    await tokens.verify(token);
  } catch (error) {
    expect(error).toBeInstanceOf(TokenRevokedError);
    return error as TokenRevokedError;
  }
  throw new Error("expected verify() to reject with TokenRevokedError");
}

describe("revokeSession", () => {
  it("invalidates only the targeted session", async () => {
    const store = new InMemoryStore();
    const tokens = makeService(store);

    const tokenA = await tokens.issue({ userId: "user-1" });
    const tokenB = await tokens.issue({ userId: "user-1" });

    const { jti } = await tokens.verify(tokenA);
    await tokens.revokeSession(jti);

    const error = await verifyAndCaptureRevocation(tokens, tokenA);
    expect(error.reason).toBe("session");
    // A second, unrevoked session for the same user is untouched.
    await expect(tokens.verify(tokenB)).resolves.toBeDefined();
  });
});

describe("revokeAllSessions", () => {
  it("invalidates every prior session for the user, but leaves other users untouched", async () => {
    const store = new InMemoryStore();
    const tokens = makeService(store);

    const userAToken1 = await tokens.issue({ userId: "user-A" });
    const userAToken2 = await tokens.issue({ userId: "user-A" });
    const userBToken = await tokens.issue({ userId: "user-B" });

    await tokens.revokeAllSessions("user-A");

    const error1 = await verifyAndCaptureRevocation(tokens, userAToken1);
    expect(error1.reason).toBe("all-sessions");
    const error2 = await verifyAndCaptureRevocation(tokens, userAToken2);
    expect(error2.reason).toBe("all-sessions");

    // Different user, never touched by revokeAllSessions("user-A").
    await expect(tokens.verify(userBToken)).resolves.toBeDefined();
  });

  it("allows the user to get a fresh, valid session after being fully revoked", async () => {
    const store = new InMemoryStore();
    const tokens = makeService(store);

    const oldToken = await tokens.issue({ userId: "user-1" });
    await tokens.revokeAllSessions("user-1");
    await expect(tokens.verify(oldToken)).rejects.toBeInstanceOf(TokenRevokedError);

    const newToken = await tokens.issue({ userId: "user-1" });
    const result = await tokens.verify(newToken);
    expect(result.userId).toBe("user-1");
  });
});
