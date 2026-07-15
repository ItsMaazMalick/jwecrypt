import { webcrypto } from "./webcrypto.js";

/** Generates a random token id (jti) for a single issued token/session. */
export function generateJti(): string {
  return webcrypto.randomUUID();
}
