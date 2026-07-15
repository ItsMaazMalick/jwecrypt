import { base64UrlDecode, base64UrlEncode } from "./base64.js";
import { TokenInvalidError } from "./errors.js";
import { EXPECTED_ALG, EXPECTED_ENC, type ProtectedHeader } from "./header.js";
import { webcrypto } from "./webcrypto.js";

// RFC 7516 JWE Compact Serialization, restricted to alg=dir / enc=A256GCM:
//   BASE64URL(header) . "" . BASE64URL(iv) . BASE64URL(ciphertext) . BASE64URL(tag)
// The encrypted-key segment is always empty because "dir" means the AEAD key
// *is* the input key — there is no per-message key to wrap. All actual
// cryptography (AES-256-GCM, CSPRNG) is delegated to the platform's
// WebCrypto implementation; only this framing is implemented locally.
const IV_BYTES = 12; // 96-bit GCM nonce, per NIST SP 800-38D
const TAG_BITS = 128;
const TAG_BYTES = TAG_BITS / 8;

function importAesGcmKey(key: Uint8Array, usage: "encrypt" | "decrypt") {
  return webcrypto.subtle.importKey("raw", toArrayBuffer(key), { name: "AES-GCM" }, false, [usage]);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export async function encryptJwe(
  payload: Record<string, unknown>,
  key: Uint8Array,
  header: ProtectedHeader,
): Promise<string> {
  const protectedHeaderB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(header)));
  // Per RFC 7516 §5.1, the AAD is the ASCII bytes of the base64url-encoded
  // header exactly as transmitted — binding the (authenticated but not
  // confidential) header to the ciphertext via the GCM tag.
  const aad = new TextEncoder().encode(protectedHeaderB64);

  const iv = new Uint8Array(IV_BYTES);
  webcrypto.getRandomValues(iv);

  const cryptoKey = await importAesGcmKey(key, "encrypt");
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));

  // WebCrypto's AES-GCM encrypt() returns ciphertext with the auth tag
  // appended — identical behavior across Node, browsers, Deno, Bun, and
  // edge runtimes (it's a W3C spec guarantee, not an implementation detail).
  const ciphertextAndTag = new Uint8Array(
    await webcrypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: TAG_BITS }, cryptoKey, plaintext),
  );
  const ciphertext = ciphertextAndTag.slice(0, ciphertextAndTag.length - TAG_BYTES);
  const tag = ciphertextAndTag.slice(ciphertextAndTag.length - TAG_BYTES);

  return [protectedHeaderB64, "", base64UrlEncode(iv), base64UrlEncode(ciphertext), base64UrlEncode(tag)].join(".");
}

export interface DecryptedJwe {
  payload: Record<string, unknown>;
  header: ProtectedHeader;
}

/**
 * Decrypts a token with an already-derived key. Callers must have already
 * validated the header via peekHeader() and performed revocation checks
 * *before* calling this — this function only handles the cryptographic step.
 * All failures (malformed framing, tampered ciphertext, wrong key, bad tag,
 * unexpected algorithm, ...) collapse into a single generic
 * TokenInvalidError so no failure-mode detail leaks to callers.
 */
export async function decryptJwe(token: string, key: Uint8Array): Promise<DecryptedJwe> {
  try {
    const parts = token.split(".");
    if (parts.length !== 5) throw new Error("malformed token");
    const [protectedHeaderB64, encryptedKeyB64, ivB64, ciphertextB64, tagB64] = parts as [
      string,
      string,
      string,
      string,
      string,
    ];

    // alg=dir never produces an encrypted-key segment; a non-empty one here
    // means this token was minted for a different (unsupported) algorithm.
    if (encryptedKeyB64 !== "") throw new Error("unexpected encrypted key segment");

    const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(protectedHeaderB64))) as ProtectedHeader;
    if (header.alg !== EXPECTED_ALG || header.enc !== EXPECTED_ENC) {
      throw new Error("unexpected algorithm");
    }

    const iv = base64UrlDecode(ivB64);
    const ciphertext = base64UrlDecode(ciphertextB64);
    const tag = base64UrlDecode(tagB64);

    const ciphertextAndTag = new Uint8Array(ciphertext.length + tag.length);
    ciphertextAndTag.set(ciphertext, 0);
    ciphertextAndTag.set(tag, ciphertext.length);

    // Must be the literal transmitted segment, not a re-serialization of the
    // parsed header — this is what the GCM tag was actually computed over.
    const aad = new TextEncoder().encode(protectedHeaderB64);
    const cryptoKey = await importAesGcmKey(key, "decrypt");

    const plaintext = await webcrypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: TAG_BITS },
      cryptoKey,
      ciphertextAndTag,
    );

    const payload = JSON.parse(new TextDecoder().decode(plaintext)) as Record<string, unknown>;
    return { payload, header };
  } catch {
    throw new TokenInvalidError("Token failed to decrypt or verify.");
  }
}
