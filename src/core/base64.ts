// Portable base64 helpers built on atob/btoa (global in Node >=20, browsers,
// Deno, Bun, and Cloudflare Workers) — deliberately avoids node:buffer so the
// same code runs unmodified across every target runtime.

export function base64Encode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function base64Decode(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// base64url (RFC 4648 §5) — unpadded, URL-safe alphabet. Used for JWE compact
// serialization segments, which must not contain "+", "/", or "=".
export function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (padded.length % 4)) % 4;
  return base64Decode(padded + "=".repeat(padLength));
}
