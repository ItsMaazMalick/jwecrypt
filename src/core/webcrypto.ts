import { ConfigurationError } from "./errors.js";

const candidate = globalThis.crypto;

if (!candidate?.subtle) {
  throw new ConfigurationError(
    "jwecrypt requires a runtime that exposes globalThis.crypto.subtle (Node >=20, browsers, Deno, Bun, Cloudflare Workers). " +
      "This runtime does not provide it.",
  );
}

export const webcrypto: typeof globalThis.crypto = candidate;
