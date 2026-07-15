import { describe, expect, it } from "vitest";

import {
  ConfigurationError,
  TokenError,
  TokenExpiredError,
  TokenInvalidError,
  TokenNotYetValidError,
  TokenRevokedError,
} from "../src/core/errors.js";

describe("error hierarchy", () => {
  it.each([
    [ConfigurationError, "CONFIGURATION_ERROR"],
    [TokenExpiredError, "TOKEN_EXPIRED"],
    [TokenNotYetValidError, "TOKEN_NOT_YET_VALID"],
    [TokenInvalidError, "TOKEN_INVALID"],
  ] as const)("%s is a TokenError with the expected code", (ErrorClass, code) => {
    const error = new ErrorClass("message");
    expect(error).toBeInstanceOf(TokenError);
    expect(error).toBeInstanceOf(Error);
    expect(error.code).toBe(code);
    expect(error.name).toBe(ErrorClass.name);
  });

  it("TokenRevokedError carries a reason distinguishing session vs all-sessions revocation", () => {
    const session = new TokenRevokedError("message", "session");
    const all = new TokenRevokedError("message", "all-sessions");
    expect(session.reason).toBe("session");
    expect(all.reason).toBe("all-sessions");
    expect(session).toBeInstanceOf(TokenError);
    expect(session.code).toBe("TOKEN_REVOKED");
  });
});
