import { describe, expect, it } from "vitest";

import { TokenInvalidError } from "../src/core/errors.js";
import { peekHeader } from "../src/core/header.js";
import { base64UrlEncode } from "../src/core/base64.js";

function tokenWithHeader(header: unknown): string {
  const encoded = base64UrlEncode(new TextEncoder().encode(JSON.stringify(header)));
  return [encoded, "", "iv", "ciphertext", "tag"].join(".");
}

const validHeader = { alg: "dir", enc: "A256GCM", kid: "v1", uid: "user-1", kv: 1, jti: "jti-1" };

describe("peekHeader", () => {
  it("accepts a well-formed header", () => {
    const header = peekHeader(tokenWithHeader(validHeader));
    expect(header).toEqual(validHeader);
  });

  it("rejects a token over 8KB before doing any decode work (DoS hardening)", () => {
    // A 50MB fake token must fail fast, not after a full base64/JSON pass.
    const huge = "A".repeat(50_000_000) + ".x.x.x.x";
    const start = performance.now();
    expect(() => peekHeader(huge)).toThrow(TokenInvalidError);
    expect(performance.now() - start).toBeLessThan(50); // generous margin; real cost should be sub-millisecond
  });

  it("rejects an empty string", () => {
    expect(() => peekHeader("")).toThrow(TokenInvalidError);
  });

  it("rejects a token that is not exactly 5 dot-separated segments", () => {
    expect(() => peekHeader("a.b.c")).toThrow(TokenInvalidError);
    expect(() => peekHeader("a.b.c.d.e.f")).toThrow(TokenInvalidError);
  });

  it("rejects a header segment that isn't valid base64url", () => {
    expect(() => peekHeader(["not valid base64!!", "", "iv", "ciphertext", "tag"].join("."))).toThrow(
      TokenInvalidError,
    );
  });

  it("rejects a header segment that decodes to non-JSON", () => {
    const encoded = base64UrlEncode(new TextEncoder().encode("not json"));
    expect(() => peekHeader([encoded, "", "iv", "ciphertext", "tag"].join("."))).toThrow(TokenInvalidError);
  });

  it("rejects a header that decodes to a JSON array instead of an object", () => {
    expect(() => peekHeader(tokenWithHeader(["not", "an", "object"]))).toThrow(TokenInvalidError);
  });

  it("rejects a header that decodes to null", () => {
    expect(() => peekHeader(tokenWithHeader(null))).toThrow(TokenInvalidError);
  });

  it("rejects an unexpected alg/enc", () => {
    expect(() => peekHeader(tokenWithHeader({ ...validHeader, alg: "A256KW" }))).toThrow(TokenInvalidError);
    expect(() => peekHeader(tokenWithHeader({ ...validHeader, enc: "A128GCM" }))).toThrow(TokenInvalidError);
  });

  it("rejects a header carrying a zip parameter (compression-oracle defense)", () => {
    expect(() => peekHeader(tokenWithHeader({ ...validHeader, zip: "DEF" }))).toThrow(TokenInvalidError);
  });

  it.each(["kid", "uid", "jti"])("rejects a header missing %s", (field) => {
    const rest: Record<string, unknown> = { ...validHeader };
    delete rest[field];
    expect(() => peekHeader(tokenWithHeader(rest))).toThrow(TokenInvalidError);
  });

  it("rejects a non-integer or non-positive kv", () => {
    expect(() => peekHeader(tokenWithHeader({ ...validHeader, kv: 0 }))).toThrow(TokenInvalidError);
    expect(() => peekHeader(tokenWithHeader({ ...validHeader, kv: 1.5 }))).toThrow(TokenInvalidError);
    expect(() => peekHeader(tokenWithHeader({ ...validHeader, kv: "1" }))).toThrow(TokenInvalidError);
  });
});
