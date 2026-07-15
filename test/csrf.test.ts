import { describe, expect, it } from "vitest";

import { createCsrfProtection } from "../src/core/csrf.js";
import { ConfigurationError } from "../src/core/errors.js";
import { generateMasterKey } from "../src/core/keygen.js";

describe("createCsrfProtection", () => {
  it("throws ConfigurationError for a secret shorter than 32 bytes", () => {
    expect(() => createCsrfProtection({ secret: "dG9vc2hvcnQ=" })).toThrow(ConfigurationError);
  });

  it("generates a token that verifies for the same sessionId", async () => {
    const csrf = createCsrfProtection({ secret: generateMasterKey() });
    const token = await csrf.generateToken("session-1");
    expect(await csrf.verifyToken(token, "session-1")).toBe(true);
  });

  it("rejects the token when checked against a different sessionId", async () => {
    const csrf = createCsrfProtection({ secret: generateMasterKey() });
    const token = await csrf.generateToken("session-1");
    expect(await csrf.verifyToken(token, "session-2")).toBe(false);
  });

  it("rejects a token signed with a different secret", async () => {
    const csrfA = createCsrfProtection({ secret: generateMasterKey() });
    const csrfB = createCsrfProtection({ secret: generateMasterKey() });
    const token = await csrfA.generateToken("session-1");
    expect(await csrfB.verifyToken(token, "session-1")).toBe(false);
  });

  it("rejects a tampered token", async () => {
    const csrf = createCsrfProtection({ secret: generateMasterKey() });
    const token = await csrf.generateToken("session-1");
    const [nonce, signature] = token.split(".");
    const tamperedSignature = signature === "AA" ? "AB" : "AA";
    expect(await csrf.verifyToken(`${nonce}.${tamperedSignature}`, "session-1")).toBe(false);
  });

  it("rejects malformed tokens without throwing", async () => {
    const csrf = createCsrfProtection({ secret: generateMasterKey() });
    expect(await csrf.verifyToken("not-a-real-token", "session-1")).toBe(false);
    expect(await csrf.verifyToken("", "session-1")).toBe(false);
    expect(await csrf.verifyToken("a.b.c", "session-1")).toBe(false);
  });

  it("resolves to false (never throws) when the header is simply missing — req.headers[...] is undefined, the most common real-world case", async () => {
    const csrf = createCsrfProtection({ secret: generateMasterKey() });
    // @ts-expect-error deliberately simulating a missing header at the JS boundary
    await expect(csrf.verifyToken(undefined, "session-1")).resolves.toBe(false);
    // @ts-expect-error same, for sessionId
    await expect(csrf.verifyToken("some.token", undefined)).resolves.toBe(false);
    // @ts-expect-error non-string header value (e.g. an array from a duplicated header)
    await expect(csrf.verifyToken(["x", "y"], "session-1")).resolves.toBe(false);
  });

  it("produces different tokens on each call (random nonce)", async () => {
    const csrf = createCsrfProtection({ secret: generateMasterKey() });
    const a = await csrf.generateToken("session-1");
    const b = await csrf.generateToken("session-1");
    expect(a).not.toBe(b);
    expect(await csrf.verifyToken(a, "session-1")).toBe(true);
    expect(await csrf.verifyToken(b, "session-1")).toBe(true);
  });
});
