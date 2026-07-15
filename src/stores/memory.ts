import type { KeyVersionStore, RevocationStore, SessionMeta, SessionStore } from "./types.js";

/**
 * The only store jwecrypt ships: KeyVersionStore + RevocationStore +
 * SessionStore backed by plain in-process Maps. Zero setup, works in any
 * JS/TS runtime (Node, edge, browser-adjacent — nothing platform-specific).
 *
 * The tradeoff, stated plainly: state lives only in this process's memory.
 * It is lost on every restart/redeploy/crash, and is not shared across
 * multiple processes or instances — so revocation only actually works if
 * your app runs as exactly one long-lived process for the lifetime you care
 * about. If you need revocation to survive a restart, or to run more than
 * one instance, implement KeyVersionStore/RevocationStore (see
 * stores/types.ts for the exact contract each method must honor) against
 * whatever database you already run — that's the intended extension point.
 */
export class InMemoryStore implements KeyVersionStore, RevocationStore, SessionStore {
  private readonly keyVersions = new Map<string, number>();
  private readonly revoked = new Map<string, number>(); // jti -> expiresAtMs
  private readonly sessions = new Map<string, SessionMeta>();

  async getCurrentKeyVersion(userId: string): Promise<number> {
    return this.keyVersions.get(userId) ?? 1;
  }

  async incrementKeyVersion(userId: string): Promise<number> {
    const next = (this.keyVersions.get(userId) ?? 1) + 1;
    this.keyVersions.set(userId, next);
    return next;
  }

  async isRevoked(jti: string): Promise<boolean> {
    const expiresAtMs = this.revoked.get(jti);
    if (expiresAtMs === undefined) return false;
    if (expiresAtMs <= Date.now()) {
      this.revoked.delete(jti);
      return false;
    }
    return true;
  }

  async revoke(jti: string, ttlSeconds: number): Promise<void> {
    // Expiry is checked lazily (here and in isRevoked()) rather than
    // scheduled via setTimeout, which avoids both a timer per revocation and
    // the 32-bit setTimeout delay overflow (delays past ~24.8 days silently
    // fire almost immediately).
    const now = Date.now();
    this.revoked.set(jti, now + ttlSeconds * 1000);

    // isRevoked() only prunes the one jti it's asked about, and a revoked
    // token is rarely presented again after its TTL (its own `exp` would
    // reject it anyway) — so without this sweep, a long-running process with
    // steady revocation traffic accumulates dead entries forever. Sweeping
    // here on every revoke() keeps this bounded to roughly "currently
    // outstanding revocations," which is what a security-critical list
    // should be capped by — pruning is always safe here specifically because
    // an expired entry's underlying token has necessarily itself expired
    // too, so removing the record can never let a still-valid revoked token
    // pass.
    for (const [key, expiresAtMs] of this.revoked) {
      if (expiresAtMs <= now) this.revoked.delete(key);
    }
  }

  async recordSession(meta: SessionMeta): Promise<void> {
    this.sessions.set(meta.jti, meta);
  }

  async listSessions(userId: string): Promise<SessionMeta[]> {
    return [...this.sessions.values()].filter((s) => s.userId === userId);
  }

  async removeSession(jti: string): Promise<void> {
    this.sessions.delete(jti);
  }

  /**
   * Diagnostic snapshot of tracked record counts. Not part of
   * KeyVersionStore/RevocationStore/SessionStore — a convenience for your
   * own tests (e.g. asserting revoked entries don't leak across a long test
   * run) or for eyeballing this store's footprint during local dev.
   */
  get diagnostics(): { trackedKeyVersions: number; trackedRevocations: number; trackedSessions: number } {
    return {
      trackedKeyVersions: this.keyVersions.size,
      trackedRevocations: this.revoked.size,
      trackedSessions: this.sessions.size,
    };
  }
}
