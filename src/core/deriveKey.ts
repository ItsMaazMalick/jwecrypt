import { webcrypto } from "./webcrypto.js";

const DERIVED_KEY_BITS = 256;
const INFO_PREFIX = "jwecrypt:v1:user-key:";

export interface DeriveUserKeyParams {
  masterKey: Uint8Array;
  userId: string;
  keyVersion: number;
}

/**
 * Derives a per-user, per-keyVersion 256-bit key from the master key via
 * HKDF-SHA256. Deterministic and never persisted — recomputed on every
 * issue()/verify() call. `userId` is used as the HKDF salt (does not need to
 * be secret, only needs to provide domain separation); `keyVersion` is
 * folded into the HKDF info string so bumping it changes every derived key
 * for that user, which is what makes revoke-all-sessions work.
 */
export async function deriveUserKey({ masterKey, userId, keyVersion }: DeriveUserKeyParams): Promise<Uint8Array> {
  const ikm = await webcrypto.subtle.importKey("raw", toArrayBuffer(masterKey), "HKDF", false, ["deriveBits"]);

  const salt = new TextEncoder().encode(userId);
  const info = new TextEncoder().encode(`${INFO_PREFIX}${keyVersion}`);

  const derivedBits = await webcrypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    ikm,
    DERIVED_KEY_BITS,
  );

  return new Uint8Array(derivedBits);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}
