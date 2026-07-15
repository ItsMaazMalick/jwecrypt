import { ConfigurationError } from "./errors.js";

const UNIT_SECONDS: Record<string, number> = {
  s: 1,
  m: 60,
  h: 60 * 60,
  d: 60 * 60 * 24,
  w: 60 * 60 * 24 * 7,
};

// Digit count is capped at 10 (up to ~9.9 billion) — comfortably more than
// any real duration needs, and small enough that Number(amount) can never
// overflow to Infinity, which would otherwise silently produce a bogus
// (and JSON.stringify-serializes-as-null) claim value downstream.
const PATTERN = /^(\d{1,10})(s|m|h|d|w)$/;

/**
 * Parses a duration into seconds. Accepts a bare number (already seconds)
 * or a string like "15m", "12h", "7d", "1w".
 */
export function parseExpiresIn(input: number | string): number {
  if (typeof input === "number") {
    if (!Number.isFinite(input) || input <= 0) {
      throw new ConfigurationError(`Invalid duration: ${input}. Must be a positive number of seconds.`);
    }
    return Math.floor(input);
  }

  const match = PATTERN.exec(input.trim());
  if (!match) {
    throw new ConfigurationError(
      `Invalid duration string: "${input}". Expected a positive integer (up to 10 digits) followed by one of s/m/h/d/w (e.g. "15m", "7d"), or a plain number of seconds.`,
    );
  }

  const [, amount, unit] = match as unknown as [string, string, string];
  const seconds = Number(amount) * UNIT_SECONDS[unit]!;

  if (!Number.isFinite(seconds) || seconds <= 0) {
    throw new ConfigurationError(`Invalid duration string: "${input}".`);
  }

  return seconds;
}
