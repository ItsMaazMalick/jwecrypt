import { describe, expect, it } from "vitest";

import { buildClaims, validateClaims } from "../src/core/claims.js";
import { ConfigurationError, TokenExpiredError, TokenInvalidError, TokenNotYetValidError } from "../src/core/errors.js";

describe("buildClaims", () => {
  it("merges payload with sub/iat/exp", () => {
    const claims = buildClaims({
      userId: "user-1",
      payload: { role: "admin" },
      issuedAtSeconds: 1000,
      expiresAtSeconds: 2000,
    });
    expect(claims).toMatchObject({ role: "admin", sub: "user-1", iat: 1000, exp: 2000 });
  });

  it.each(["__proto__", "constructor", "prototype"])(
    "rejects a payload containing the reserved key %s",
    (key) => {
      expect(() =>
        buildClaims({
          userId: "user-1",
          payload: JSON.parse(`{"${key}": {"polluted": true}}`) as Record<string, unknown>,
          issuedAtSeconds: 1000,
          expiresAtSeconds: 2000,
        }),
      ).toThrow(ConfigurationError);
    },
  );

  it("does not let a polluted payload key change the resulting object's prototype", () => {
    let claims: Record<string, unknown> | undefined;
    let threw = false;
    try {
      claims = buildClaims({
        userId: "user-1",
        payload: JSON.parse('{"__proto__": {"polluted": true}}') as Record<string, unknown>,
        issuedAtSeconds: 1000,
        expiresAtSeconds: 2000,
      });
    } catch {
      threw = true;
    }
    expect(threw).toBe(true);
    expect(claims).toBeUndefined();
    // Regardless, no global pollution should ever occur.
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });
});

describe("validateClaims", () => {
  const now = 10_000;

  it("passes for a valid, unexpired token", () => {
    expect(() => validateClaims({ exp: now + 100 }, { nowSeconds: now })).not.toThrow();
  });

  it("throws TokenExpiredError once exp has passed", () => {
    expect(() => validateClaims({ exp: now - 1 }, { nowSeconds: now })).toThrow(TokenExpiredError);
  });

  it("honors clockToleranceSeconds on exp", () => {
    expect(() =>
      validateClaims({ exp: now - 5 }, { nowSeconds: now, clockToleranceSeconds: 10 }),
    ).not.toThrow();
  });

  it("throws TokenNotYetValidError before nbf", () => {
    expect(() => validateClaims({ exp: now + 100, nbf: now + 50 }, { nowSeconds: now })).toThrow(
      TokenNotYetValidError,
    );
  });

  it("throws TokenInvalidError on issuer mismatch", () => {
    expect(() =>
      validateClaims({ exp: now + 100, iss: "other" }, { nowSeconds: now, issuer: "expected" }),
    ).toThrow(TokenInvalidError);
  });

  it("throws TokenInvalidError on audience mismatch", () => {
    expect(() =>
      validateClaims({ exp: now + 100, aud: "other" }, { nowSeconds: now, audience: "expected" }),
    ).toThrow(TokenInvalidError);
  });

  it("throws TokenInvalidError when exp is missing", () => {
    expect(() => validateClaims({}, { nowSeconds: now })).toThrow(TokenInvalidError);
  });
});
