/**
 * Runnable end-to-end walkthrough of jwecrypt's core promise:
 * encrypted session tokens, per-user key isolation, single-session
 * revocation, and instant revoke-all-sessions on suspicious activity.
 *
 * Run with: npm run example
 */
import assert from "node:assert/strict";

import { InMemoryStore, TokenRevokedError, createTokenService, generateMasterKey } from "../src/index.js";

async function main() {
  // In production, generate this once and store it in a secret manager /
  // env var. Never commit it, never regenerate it without a rotation plan
  // (see the master-key-rotation section of the README).
  const masterKey = generateMasterKey();

  // InMemoryStore is the only store jwecrypt ships: plain JS Maps, works
  // anywhere, zero setup. State lives only in this process's memory — it
  // does not survive a restart and is not shared across multiple instances.
  // See the README for what that means for production use.
  const tokens = createTokenService({
    masterKeys: { v1: masterKey },
    currentMasterKeyId: "v1",
    store: new InMemoryStore(),
    issuer: "quickstart-example",
  });

  console.log("1. Issuing tokens for two different users...");
  const userAToken = await tokens.issue({ userId: "user-A", payload: { role: "admin" }, expiresIn: "15m" });
  const userBToken = await tokens.issue({ userId: "user-B", payload: { role: "member" }, expiresIn: "15m" });

  console.log("   user-A token:", userAToken);
  assert.ok(!userAToken.includes("admin"), "payload must not be readable without the master key");
  console.log("   (payload is opaque ciphertext — unlike a JWT, no one can read `role` without the master key)\n");

  console.log("2. Verifying both tokens...");
  const verifiedA = await tokens.verify(userAToken);
  const verifiedB = await tokens.verify(userBToken);
  assert.equal(verifiedA.payload["role"], "admin");
  assert.equal(verifiedB.payload["role"], "member");
  console.log("   both verified OK\n");

  console.log("3. Issuing a second session for user-A, then revoking only the first one...");
  const userASecondToken = await tokens.issue({ userId: "user-A", payload: { role: "admin" } });
  await tokens.revokeSession(verifiedA.jti);

  await assert.rejects(() => tokens.verify(userAToken), TokenRevokedError);
  const secondStillValid = await tokens.verify(userASecondToken);
  assert.equal(secondStillValid.userId, "user-A");
  console.log("   first session revoked; user-A's second session is still valid\n");

  console.log("4. Suspicious activity detected on user-A -> revoking ALL of user-A's sessions...");
  await tokens.revokeAllSessions("user-A");

  await assert.rejects(() => tokens.verify(userASecondToken), TokenRevokedError);
  console.log("   every prior user-A session is now invalid");

  const stillFineB = await tokens.verify(userBToken);
  assert.equal(stillFineB.userId, "user-B");
  console.log("   user-B is completely unaffected (key isolation between users)\n");

  console.log("5. user-A logs back in and gets a brand new, valid session...");
  const freshToken = await tokens.issue({ userId: "user-A", payload: { role: "admin" } });
  const freshResult = await tokens.verify(freshToken);
  assert.equal(freshResult.userId, "user-A");
  console.log("   new session verifies normally\n");

  console.log("All assertions passed.");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
