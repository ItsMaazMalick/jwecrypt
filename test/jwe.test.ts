import { describe, expect, it } from "vitest";

import { TokenInvalidError } from "../src/core/errors.js";
import type { ProtectedHeader } from "../src/core/header.js";
import { decryptJwe, encryptJwe } from "../src/core/jwe.js";

const key = new Uint8Array(32).fill(7);
const header: ProtectedHeader = { alg: "dir", enc: "A256GCM", kid: "v1", uid: "user-1", kv: 1, jti: "jti-1" };

describe("encryptJwe / decryptJwe", () => {
  it("round-trips a payload", async () => {
    const token = await encryptJwe({ role: "admin" }, key, header);
    const { payload, header: decodedHeader } = await decryptJwe(token, key);
    expect(payload).toEqual({ role: "admin" });
    expect(decodedHeader.uid).toBe("user-1");
    expect(decodedHeader.jti).toBe("jti-1");
  });

  it("rejects a tampered ciphertext", async () => {
    const token = await encryptJwe({ role: "admin" }, key, header);
    const parts = token.split(".");
    const ciphertext = parts[3]!;
    // Flip a character in the middle of the segment, not the last one — the
    // final base64url character of a partial quantum can carry unused
    // padding bits that decode to the same byte, which would make this test
    // flaky depending on payload length instead of exercising real tampering.
    const middle = Math.floor(ciphertext.length / 2);
    const currentChar = ciphertext[middle]!;
    const replacementChar = currentChar === "A" ? "B" : "A";
    const flipped = ciphertext.slice(0, middle) + replacementChar + ciphertext.slice(middle + 1);
    parts[3] = flipped;
    const tampered = parts.join(".");

    await expect(decryptJwe(tampered, key)).rejects.toBeInstanceOf(TokenInvalidError);
  });

  it("rejects a tampered protected header (proves AAD binding)", async () => {
    const token = await encryptJwe({ role: "admin" }, key, header);
    const parts = token.split(".");
    const decodedHeader = JSON.parse(Buffer.from(parts[0]!, "base64url").toString("utf8"));
    decodedHeader.uid = "attacker";
    parts[0] = Buffer.from(JSON.stringify(decodedHeader)).toString("base64url");
    const tampered = parts.join(".");

    await expect(decryptJwe(tampered, key)).rejects.toBeInstanceOf(TokenInvalidError);
  });

  it("rejects the wrong key", async () => {
    const token = await encryptJwe({ role: "admin" }, key, header);
    const wrongKey = new Uint8Array(32).fill(9);
    await expect(decryptJwe(token, wrongKey)).rejects.toBeInstanceOf(TokenInvalidError);
  });

  it("rejects tokens using a different key-management/content-encryption algorithm", async () => {
    // A well-formed 5-segment compact JWE claiming key-wrap ("A256KW")
    // instead of direct encryption ("dir"), with a non-empty encrypted-key
    // segment as a real A256KW token would have. decryptJwe must reject this
    // on the algorithm/framing check, before ever touching AES-GCM.
    const fakeHeader = Buffer.from(JSON.stringify({ alg: "A256KW", enc: "A256GCM" })).toString("base64url");
    const fakeEncryptedKey = Buffer.from(new Uint8Array(32)).toString("base64url");
    const token = [fakeHeader, fakeEncryptedKey, "AAAAAAAAAAAAAAAA", "AAAA", "AAAAAAAAAAAAAAAAAAAAAA"].join(".");

    await expect(decryptJwe(token, key)).rejects.toBeInstanceOf(TokenInvalidError);
  });
});
