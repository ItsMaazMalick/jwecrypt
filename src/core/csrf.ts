import { base64Decode, base64Encode } from "./base64.js";
import { ConfigurationError } from "./errors.js";
import { webcrypto } from "./webcrypto.js";

const MIN_SECRET_BYTES = 32;
const NONCE_BYTES = 16;

export interface CsrfConfig {
  /** A dedicated secret for signing CSRF tokens (>= 32 bytes, base64 or raw bytes). Do not reuse a `masterKeys` entry — keep token encryption and CSRF signing keys independent. */
  secret: string | Uint8Array;
}

export interface CsrfProtection {
  /** Mints a token bound to `sessionId` (e.g. the verified request's `jti`, or a pre-auth anti-CSRF session id for login/signup forms). */
  generateToken(sessionId: string): Promise<string>;
  /** Verifies a token was minted for this exact `sessionId` and hasn't been tampered with. Does not throw — returns false on any failure, including malformed input. */
  verifyToken(token: string, sessionId: string): Promise<boolean>;
}

/**
 * CSRF only matters if a browser attaches credentials to a request
 * automatically — i.e. you're transporting the jwecrypt token via a cookie.
 * If you instead send it as `Authorization: Bearer <token>` from
 * application JS, cross-site requests structurally cannot replicate that
 * (browsers won't let a page on another origin read your token or attach a
 * custom header to a cross-site request), and you don't need this module at
 * all.
 *
 * If you do use a cookie, this implements a signed double-submit cookie:
 * the token is set as a *readable* (non-httpOnly) cookie so your own
 * same-origin JS can copy it into a request header; a real cross-site
 * attacker cannot read it due to the same-origin policy, so their forged
 * request cannot reproduce a matching header. The signature additionally
 * binds the token to a `sessionId` so a token minted for one session can't
 * be replayed against another.
 */
export function createCsrfProtection(config: CsrfConfig): CsrfProtection {
  let secretBytes: Uint8Array;
  if (typeof config.secret === "string") {
    try {
      secretBytes = base64Decode(config.secret);
    } catch {
      throw new ConfigurationError("CSRF secret is not valid base64.");
    }
  } else {
    secretBytes = config.secret;
  }

  if (secretBytes.length < MIN_SECRET_BYTES) {
    throw new ConfigurationError(
      `CSRF secret is only ${secretBytes.length} bytes; a minimum of ${MIN_SECRET_BYTES} bytes (256 bits) is required.`,
    );
  }

  const keyPromise = webcrypto.subtle.importKey(
    "raw",
    toArrayBuffer(secretBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );

  async function sign(sessionId: string, nonce: Uint8Array): Promise<Uint8Array> {
    const key = await keyPromise;
    const message = new TextEncoder().encode(`${sessionId}.${base64Encode(nonce)}`);
    const signature = await webcrypto.subtle.sign("HMAC", key, toArrayBuffer(message));
    return new Uint8Array(signature);
  }

  return {
    async generateToken(sessionId: string): Promise<string> {
      const nonce = new Uint8Array(NONCE_BYTES);
      webcrypto.getRandomValues(nonce);
      const signature = await sign(sessionId, nonce);
      return `${base64Encode(nonce)}.${base64Encode(signature)}`;
    },

    async verifyToken(token: string, sessionId: string): Promise<boolean> {
      // Guards against the single most common real-world case: a request
      // that simply omits the CSRF header entirely (req.headers[...] is
      // undefined, not a string). That must resolve to false like any other
      // invalid token, per this method's documented contract — not throw.
      if (typeof token !== "string" || typeof sessionId !== "string") return false;

      const parts = token.split(".");
      if (parts.length !== 2) return false;
      const [nonceB64, signatureB64] = parts as [string, string];

      let nonce: Uint8Array;
      let providedSignature: Uint8Array;
      try {
        nonce = base64Decode(nonceB64);
        providedSignature = base64Decode(signatureB64);
      } catch {
        return false;
      }

      const expectedSignature = await sign(sessionId, nonce);
      return constantTimeEqual(providedSignature, expectedSignature);
    },
  };
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] as number) ^ (b[i] as number);
  }
  return diff === 0;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}
