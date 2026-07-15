import { ConfigurationError, TokenExpiredError, TokenInvalidError, TokenNotYetValidError } from "./errors.js";

export interface BuildClaimsParams {
  userId: string;
  payload: Record<string, unknown>;
  issuedAtSeconds: number;
  expiresAtSeconds: number;
  notBeforeSeconds?: number;
  issuer?: string;
  audience?: string;
}

// Object spread (`{...payload}`) performs an ordinary [[Set]] for each key,
// which means a payload containing a literal "__proto__" key reassigns the
// resulting claims object's prototype instead of setting a data property —
// classic prototype-pollution shape. Reject it outright rather than relying
// on callers to sanitize req.body-derived payloads themselves.
const FORBIDDEN_PAYLOAD_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function assertSafePayloadKeys(payload: Record<string, unknown>): void {
  for (const key of Object.keys(payload)) {
    if (FORBIDDEN_PAYLOAD_KEYS.has(key)) {
      throw new ConfigurationError(`issue() payload must not contain the reserved key "${key}".`);
    }
  }
}

/** Merges caller-supplied payload with standard registered claims. */
export function buildClaims(params: BuildClaimsParams): Record<string, unknown> {
  assertSafePayloadKeys(params.payload);

  const claims: Record<string, unknown> = {
    ...params.payload,
    sub: params.userId,
    iat: params.issuedAtSeconds,
    exp: params.expiresAtSeconds,
  };
  if (params.notBeforeSeconds !== undefined) claims["nbf"] = params.notBeforeSeconds;
  if (params.issuer !== undefined) claims["iss"] = params.issuer;
  if (params.audience !== undefined) claims["aud"] = params.audience;
  return claims;
}

export interface ValidateClaimsOptions {
  issuer?: string;
  audience?: string;
  clockToleranceSeconds?: number;
  nowSeconds?: number;
}

/** Validates standard registered claims on a decrypted payload. Throws on any violation. */
export function validateClaims(payload: Record<string, unknown>, options: ValidateClaimsOptions = {}): void {
  const tolerance = options.clockToleranceSeconds ?? 0;
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);

  const exp = payload["exp"];
  if (typeof exp !== "number") {
    throw new TokenInvalidError("Token is missing a valid exp claim.");
  }
  if (now - tolerance >= exp) {
    throw new TokenExpiredError("Token has expired.");
  }

  const nbf = payload["nbf"];
  if (nbf !== undefined) {
    if (typeof nbf !== "number") {
      throw new TokenInvalidError("Token has an invalid nbf claim.");
    }
    if (now + tolerance < nbf) {
      throw new TokenNotYetValidError("Token is not yet valid.");
    }
  }

  if (options.issuer !== undefined && payload["iss"] !== options.issuer) {
    throw new TokenInvalidError("Token issuer does not match.");
  }

  if (options.audience !== undefined && payload["aud"] !== options.audience) {
    throw new TokenInvalidError("Token audience does not match.");
  }
}
