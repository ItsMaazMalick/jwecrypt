import { base64UrlDecode } from "./base64.js";
import { TokenInvalidError } from "./errors.js";

export const EXPECTED_ALG = "dir" as const;
export const EXPECTED_ENC = "A256GCM" as const;

// Rejects oversized input before any decode/parse work runs. verify() is
// typically called on every incoming request with fully attacker-controlled
// input *before* any auth check — without a cap here, a multi-MB token would
// force a full base64url-decode + JSON.parse per request, a cheap remote CPU/
// memory-exhaustion DoS. 8 KiB comfortably covers any realistic session
// token (a handful of claims); legitimate infra (CDNs, load balancers,
// browsers) commonly caps single headers/cookies well below this anyway.
const MAX_TOKEN_LENGTH = 8192;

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
  // A JWE header is an open JSON object by design (RFC 7516 §4); the index
  // signature reflects that, not any particular library's typing.
  [key: string]: unknown;
}

/**
 * Reads (without decrypting) and strictly validates a token's protected
 * header. This is the pre-decrypt step used to look up the current key
 * version and revocation status before spending a WebCrypto call on
 * derivation + decryption.
 */
export function peekHeader(token: string): ProtectedHeader {
  if (typeof token !== "string" || token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
    throw new TokenInvalidError("Malformed token.");
  }

  // RFC 7516 §3.1 compact serialization: 5 dot-separated segments (the
  // encrypted-key segment is empty for alg=dir).
  const parts = token.split(".");
  if (parts.length !== 5) {
    throw new TokenInvalidError("Malformed token.");
  }

  let raw: Record<string, unknown>;
  try {
    const json = new TextDecoder().decode(base64UrlDecode(parts[0]!));
    raw = JSON.parse(json) as Record<string, unknown>;
  } catch {
    throw new TokenInvalidError("Malformed token.");
  }

  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new TokenInvalidError("Malformed token.");
  }

  if (raw["alg"] !== EXPECTED_ALG || raw["enc"] !== EXPECTED_ENC) {
    throw new TokenInvalidError("Unexpected token algorithm.");
  }
  if (raw["zip"] !== undefined) {
    // This implementation does not support JWE compression at all, but
    // reject explicitly as defense-in-depth against compression-oracle
    // attacks (e.g. CRIME/BREACH-style plaintext recovery).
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
