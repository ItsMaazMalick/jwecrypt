import { describe, expect, it } from "vitest";

import { parseExpiresIn } from "../src/core/duration.js";
import { ConfigurationError } from "../src/core/errors.js";

describe("parseExpiresIn", () => {
  it("passes a positive finite number through as seconds", () => {
    expect(parseExpiresIn(90)).toBe(90);
  });

  it("parses s/m/h/d/w suffixes", () => {
    expect(parseExpiresIn("30s")).toBe(30);
    expect(parseExpiresIn("15m")).toBe(15 * 60);
    expect(parseExpiresIn("12h")).toBe(12 * 60 * 60);
    expect(parseExpiresIn("7d")).toBe(7 * 60 * 60 * 24);
    expect(parseExpiresIn("2w")).toBe(2 * 60 * 60 * 24 * 7);
  });

  it.each([0, -5, Infinity, NaN])("rejects non-positive/non-finite numbers: %s", (value) => {
    expect(() => parseExpiresIn(value)).toThrow(ConfigurationError);
  });

  it("rejects a malformed duration string", () => {
    expect(() => parseExpiresIn("fifteen minutes")).toThrow(ConfigurationError);
    expect(() => parseExpiresIn("15")).toThrow(ConfigurationError);
    expect(() => parseExpiresIn("-15m")).toThrow(ConfigurationError);
  });

  it("rejects a digit string long enough to overflow to Infinity, instead of silently returning a bogus value", () => {
    // 20 digits comfortably overflows Number.MAX_SAFE_INTEGER territory and
    // would evaluate to Infinity if unbounded; must be rejected outright
    // rather than producing a claim value that silently breaks downstream.
    expect(() => parseExpiresIn("9".repeat(20) + "d")).toThrow(ConfigurationError);
  });

  it("accepts a large but sane duration (10 digits)", () => {
    expect(parseExpiresIn("9999999999s")).toBe(9999999999);
  });
});
