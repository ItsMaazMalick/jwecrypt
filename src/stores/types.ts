/**
 * Tracks the current key version per user. Bumping a user's version
 * instantly invalidates every token previously issued for that user — this
 * is what powers `revokeAllSessions()`.
 *
 * Implementation contract (must be honored by every adapter):
 *  - `getCurrentKeyVersion` MUST return `1` for any userId with no existing
 *    record. Never throw for an unknown user — issue()/verify() rely on this
 *    so there is no separate "create user" step.
 *  - `incrementKeyVersion` MUST be atomic (e.g. Redis INCR, or an SQL
 *    `UPDATE ... SET version = version + 1 RETURNING version` inside a
 *    transaction). A lost update here would mean a "revoke all sessions"
 *    call silently fails to invalidate concurrently-issued tokens.
 */
export interface KeyVersionStore {
  getCurrentKeyVersion(userId: string): Promise<number>;
  incrementKeyVersion(userId: string): Promise<number>;
}

/**
 * Tracks individually revoked tokens (single-session revocation), keyed by
 * `jti`. Entries should expire on their own after `ttlSeconds` — a revoked
 * token can never be used again after its own `exp` passes anyway, so there
 * is no need to keep the record forever.
 *
 * Implementation contract:
 *  - `isRevoked` MUST return `false` for any jti with no record (including
 *    one whose TTL has already elapsed).
 *  - `revoke` MUST be safe to call multiple times for the same jti (idempotent).
 */
export interface RevocationStore {
  isRevoked(jti: string): Promise<boolean>;
  revoke(jti: string, ttlSeconds: number): Promise<void>;
}

export interface SessionMeta {
  jti: string;
  userId: string;
  issuedAtSeconds: number;
  expiresAtSeconds: number;
  /** Free-form context supplied by the caller at issue() time (device, IP, user agent, ...). */
  context?: Record<string, unknown>;
}

/**
 * Optional: records session metadata for "list my active sessions" /
 * "sign out this device" UIs. Not required to use jwecrypt's core
 * issue/verify/revoke flow.
 */
export interface SessionStore {
  recordSession(meta: SessionMeta): Promise<void>;
  listSessions(userId: string): Promise<SessionMeta[]>;
  removeSession(jti: string): Promise<void>;
}

/** The store surface required for core token operations (issue/verify/revoke). */
export type TokenStore = KeyVersionStore & RevocationStore;
