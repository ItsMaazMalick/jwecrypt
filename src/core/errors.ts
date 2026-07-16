/** Base class for every error thrown by jwecrypt. */
export abstract class TokenError extends Error {
  abstract readonly code: string;

  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/**
 * Bad usage, not a bad token: thrown synchronously from createTokenService()
 * when config is invalid (fail fast, not on first request), or from
 * issue() when the call itself is malformed (e.g. a payload containing a
 * reserved key like "__proto__").
 */
export class ConfigurationError extends TokenError {
  readonly code = "CONFIGURATION_ERROR";
}

/** Token's `exp` claim is in the past (relative to now +/- clockToleranceSeconds). */
export class TokenExpiredError extends TokenError {
  readonly code = "TOKEN_EXPIRED";
}

/** Token's `nbf` claim is in the future. */
export class TokenNotYetValidError extends TokenError {
  readonly code = "TOKEN_NOT_YET_VALID";
}

/**
 * Token was explicitly revoked. `reason` distinguishes a single-session kill
 * from a revoke-all-sessions (suspicious activity) event, but both mean the
 * same thing to most consumers: force logout, don't offer silent refresh.
 */
export class TokenRevokedError extends TokenError {
  readonly code = "TOKEN_REVOKED";
  readonly reason: "session" | "all-sessions";

  constructor(message: string, reason: "session" | "all-sessions") {
    super(message);
    this.reason = reason;
  }
}

/**
 * Token is malformed, tampered, encrypted with an unexpected algorithm, or
 * references an unknown master key. Deliberately generic — never leaks
 * *why* decryption failed, to avoid giving an attacker an oracle.
 */
export class TokenInvalidError extends TokenError {
  readonly code = "TOKEN_INVALID";
}

/**
 * A store adapter (e.g. RedisRestStore) failed to complete an operation —
 * network failure, timeout, non-2xx response, or a backend-reported command
 * error. Deliberately distinct from TokenInvalidError: this means "we
 * couldn't determine whether the token is valid," not "the token is bad."
 * Callers should generally treat this as a 5xx/service-unavailable
 * condition, not as an authentication failure.
 */
export class StoreError extends TokenError {
  readonly code = "STORE_ERROR";
}
