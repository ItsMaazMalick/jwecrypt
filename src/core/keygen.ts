import { base64Encode } from "./base64.js";
import { webcrypto } from "./webcrypto.js";

const MASTER_KEY_BYTES = 32;

/**
 * Generates a new 256-bit master key, base64-encoded, suitable for use as a
 * `masterKeys` entry when constructing a token service. Run this once per
 * key you intend to use (e.g. `node -e "require('jwecrypt').generateMasterKey()"`)
 * and store the result in a secret manager / env var — never commit it.
 */
export function generateMasterKey(): string {
  const bytes = new Uint8Array(MASTER_KEY_BYTES);
  webcrypto.getRandomValues(bytes);
  return base64Encode(bytes);
}
