import { decodeProtectedHeader } from "jose";

import { TokenInvalidError } from "./errors.js";

export const EXPECTED_ALG = "dir" as const;
export const EXPECTED_ENC = "A256GCM" as const;

/**
 * The JWE protected header. It is authenticated (bound to the ciphertext via
 * the AEAD tag) but NOT confidential — anyone can read it. `uid`/`kv` are
 * safe to expose because tampering with either invalidates the GCM tag.
 * Standard claims (exp/iat/sub/...) intentionally do NOT live here — they go
 * in the encrypted payload instead, which is the whole point of using JWE
 * over plaintext-payload JWT.
 */
export interface ProtectedHeader {
  alg: typeof EXPECTED_ALG;
  enc: typeof EXPECTED_ENC;
  /** Identifies which master key was used, for key rotation support. */
  kid: string;
  /** The user this token belongs to. */
  uid: string;
  /** The key version this token was encrypted under. */
  kv: number;
  /** Unique id for this token/session, used for single-session revocation. */
  jti: string;
  // jose's JWE header types require an index signature for extensibility.
  [key: string]: unknown;
}

/**
 * Reads (without decrypting) and strictly validates a token's protected
 * header. This is the pre-decrypt step used to look up the current key
 * version and revocation status before spending a WebCrypto call on
 * derivation + decryption.
 */
export function peekHeader(token: string): ProtectedHeader {
  let raw: ReturnType<typeof decodeProtectedHeader>;
  try {
    raw = decodeProtectedHeader(token);
  } catch {
    throw new TokenInvalidError("Malformed token.");
  }

  if (raw.alg !== EXPECTED_ALG || raw.enc !== EXPECTED_ENC) {
    throw new TokenInvalidError("Unexpected token algorithm.");
  }
  if (raw.zip !== undefined) {
    // jose does not implement JWE compression at all, but reject explicitly
    // as defense-in-depth against compression-oracle attacks.
    throw new TokenInvalidError("Compressed tokens are not supported.");
  }
  if (typeof raw.kid !== "string" || !raw.kid) {
    throw new TokenInvalidError("Token is missing a master key id.");
  }
  if (typeof raw["uid"] !== "string" || !raw["uid"]) {
    throw new TokenInvalidError("Token is missing a user id.");
  }
  if (typeof raw["kv"] !== "number" || !Number.isInteger(raw["kv"]) || raw["kv"] < 1) {
    throw new TokenInvalidError("Token is missing a valid key version.");
  }
  if (typeof raw["jti"] !== "string" || !raw["jti"]) {
    throw new TokenInvalidError("Token is missing a token id.");
  }

  return {
    alg: EXPECTED_ALG,
    enc: EXPECTED_ENC,
    kid: raw.kid,
    uid: raw["uid"],
    kv: raw["kv"],
    jti: raw["jti"],
  };
}
