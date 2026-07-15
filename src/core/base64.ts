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
