import { CompactEncrypt, compactDecrypt } from "jose";

import { TokenInvalidError } from "./errors.js";
import { EXPECTED_ALG, EXPECTED_ENC, type ProtectedHeader } from "./header.js";

export async function encryptJwe(
  payload: Record<string, unknown>,
  key: Uint8Array,
  header: ProtectedHeader,
): Promise<string> {
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  return new CompactEncrypt(plaintext).setProtectedHeader(header).encrypt(key);
}

export interface DecryptedJwe {
  payload: Record<string, unknown>;
  header: ProtectedHeader;
}

/**
 * Decrypts a token with an already-derived key. Callers must have already
 * validated the header via peekHeader() and performed revocation checks
 * *before* calling this — this function only handles the cryptographic step.
 * All jose failures (tampered ciphertext, wrong key, bad tag, ...) collapse
 * into a single generic TokenInvalidError so no crypto-failure detail leaks.
 */
export async function decryptJwe(token: string, key: Uint8Array): Promise<DecryptedJwe> {
  try {
    const { plaintext, protectedHeader } = await compactDecrypt(token, key, {
      keyManagementAlgorithms: [EXPECTED_ALG],
      contentEncryptionAlgorithms: [EXPECTED_ENC],
    });

    const payload = JSON.parse(new TextDecoder().decode(plaintext)) as Record<string, unknown>;
    return { payload, header: protectedHeader as unknown as ProtectedHeader };
  } catch {
    throw new TokenInvalidError("Token failed to decrypt or verify.");
  }
}
