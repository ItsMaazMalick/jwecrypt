import { base64Decode } from "./base64.js";
import { ConfigurationError } from "./errors.js";
import { TokenInvalidError } from "./errors.js";

const MIN_MASTER_KEY_BYTES = 32;

/** Accepts a base64 string or raw bytes, and returns raw key bytes >= 32 bytes. */
export function normalizeMasterKey(raw: string | Uint8Array, masterKeyId: string): Uint8Array {
  let bytes: Uint8Array;
  if (typeof raw === "string") {
    try {
      bytes = base64Decode(raw);
    } catch {
      throw new ConfigurationError(`Master key "${masterKeyId}" is not valid base64.`);
    }
  } else {
    bytes = raw;
  }

  if (bytes.length < MIN_MASTER_KEY_BYTES) {
    throw new ConfigurationError(
      `Master key "${masterKeyId}" is only ${bytes.length} bytes; a minimum of ${MIN_MASTER_KEY_BYTES} bytes (256 bits) is required. ` +
        "Use generateMasterKey() to produce a suitable key.",
    );
  }

  return bytes;
}

export interface NormalizedMasterKeys {
  keys: ReadonlyMap<string, Uint8Array>;
  currentKeyId: string;
}

export function normalizeMasterKeys(
  masterKeys: Record<string, string | Uint8Array>,
  currentMasterKeyId: string,
): NormalizedMasterKeys {
  const entries = Object.entries(masterKeys);
  if (entries.length === 0) {
    throw new ConfigurationError("At least one master key must be provided via `masterKeys`.");
  }

  const keys = new Map<string, Uint8Array>();
  for (const [id, raw] of entries) {
    keys.set(id, normalizeMasterKey(raw, id));
  }

  if (!keys.has(currentMasterKeyId)) {
    throw new ConfigurationError(
      `currentMasterKeyId "${currentMasterKeyId}" does not match any key in \`masterKeys\` (available: ${entries
        .map(([id]) => id)
        .join(", ")}).`,
    );
  }

  return { keys, currentKeyId: currentMasterKeyId };
}

/** Resolves a masterKeyId claimed by a token header to its raw key bytes. Rejects unknown ids. */
export function resolveMasterKey(keys: ReadonlyMap<string, Uint8Array>, masterKeyId: string): Uint8Array {
  const key = keys.get(masterKeyId);
  if (!key) {
    throw new TokenInvalidError("Token references an unknown master key.");
  }
  return key;
}
