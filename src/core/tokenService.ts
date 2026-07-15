import { buildClaims, validateClaims } from "./claims.js";
import { deriveUserKey } from "./deriveKey.js";
import { parseExpiresIn } from "./duration.js";
import { ConfigurationError, TokenRevokedError } from "./errors.js";
import { EXPECTED_ALG, EXPECTED_ENC, peekHeader } from "./header.js";
import { generateJti } from "./ids.js";
import { decryptJwe, encryptJwe } from "./jwe.js";
import { normalizeMasterKeys, resolveMasterKey } from "./masterKeys.js";
import type { SessionStore, TokenStore } from "../stores/types.js";

const DEFAULT_MAX_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
const DEFAULT_EXPIRES_IN = "15m";

export interface TokenServiceConfig {
  /** All known master keys, base64-encoded or raw bytes, keyed by an id you choose. */
  masterKeys: Record<string, string | Uint8Array>;
  /** Which entry in `masterKeys` is used to encrypt newly issued tokens. Older ids remain valid for verifying existing tokens (key rotation). */
  currentMasterKeyId: string;
  /** Backs key-version tracking and single-session revocation. See stores/types.ts for the contract each method must honor. */
  store: TokenStore;
  /** Optional: records session metadata for "list active sessions" UIs. */
  sessionStore?: SessionStore;
  issuer?: string;
  audience?: string;
  /** Default token lifetime when `issue()` doesn't specify one. Defaults to "15m". */
  defaultExpiresIn?: number | string;
  /** Hard ceiling on token lifetime; requests for longer are silently clamped. Defaults to 30 days. */
  maxTtlSeconds?: number;
  /** Leeway (seconds) applied to exp/nbf checks to tolerate clock drift. Defaults to 0. */
  clockToleranceSeconds?: number;
  /**
   * Opt-in: cache a user's current key version for this many milliseconds
   * instead of hitting the store on every verify() call. Defaults to 0 (no
   * caching — every verify() is guaranteed to see revocation immediately).
   * Trades revocation latency for fewer store round trips; only raise this
   * for high-QPS deployments that have accepted that tradeoff explicitly.
   */
  keyVersionCacheTtlMs?: number;
}

export interface IssueParams {
  userId: string;
  payload?: Record<string, unknown>;
  expiresIn?: number | string;
  notBefore?: number | string;
  /** Free-form metadata (device, IP, user agent, ...) forwarded to sessionStore.recordSession, if configured. */
  context?: Record<string, unknown>;
}

export interface VerifyResult {
  payload: Record<string, unknown>;
  jti: string;
  userId: string;
  keyVersion: number;
  issuedAtSeconds: number;
  expiresAtSeconds: number;
}

export interface RevokeSessionOptions {
  /** How long the revocation record should live. Defaults to `maxTtlSeconds`, which safely outlives any token that could still be valid. */
  ttlSeconds?: number;
}

export interface TokenService {
  issue(params: IssueParams): Promise<string>;
  verify(token: string): Promise<VerifyResult>;
  /** Revokes a single token/session by jti. Other sessions for the same user are unaffected. */
  revokeSession(jti: string, options?: RevokeSessionOptions): Promise<void>;
  /** Revokes every token ever issued for this user (suspicious activity / "log out everywhere"). Other users are unaffected. */
  revokeAllSessions(userId: string): Promise<void>;
}

export function createTokenService(config: TokenServiceConfig): TokenService {
  const { keys: masterKeys, currentKeyId: currentMasterKeyId } = normalizeMasterKeys(
    config.masterKeys,
    config.currentMasterKeyId,
  );

  const store = config.store;
  const sessionStore = config.sessionStore;
  const maxTtlSeconds = config.maxTtlSeconds ?? DEFAULT_MAX_TTL_SECONDS;
  const clockToleranceSeconds = config.clockToleranceSeconds ?? 0;
  const keyVersionCacheTtlMs = config.keyVersionCacheTtlMs ?? 0;

  if (maxTtlSeconds <= 0) {
    throw new ConfigurationError("maxTtlSeconds must be a positive number of seconds.");
  }

  // peekHeader() below reads `uid` from a token's header before any
  // cryptographic check has run — an attacker can put an arbitrary string
  // there. Without a cap, flooding verify() with garbage tokens carrying
  // distinct fake uids would grow this cache without bound (memory
  // exhaustion). MAX_CACHE_ENTRIES + FIFO eviction bounds it regardless of
  // how many distinct (real or fake) userIds are ever seen.
  const MAX_KEY_VERSION_CACHE_ENTRIES = 50_000;
  const keyVersionCache = new Map<string, { version: number; expiresAtMs: number }>();

  function cacheKeyVersion(userId: string, version: number): void {
    if (keyVersionCache.size >= MAX_KEY_VERSION_CACHE_ENTRIES) {
      const oldestKey = keyVersionCache.keys().next().value;
      if (oldestKey !== undefined) keyVersionCache.delete(oldestKey);
    }
    keyVersionCache.set(userId, { version, expiresAtMs: Date.now() + keyVersionCacheTtlMs });
  }

  async function getCachedKeyVersion(userId: string): Promise<number> {
    if (keyVersionCacheTtlMs > 0) {
      const cached = keyVersionCache.get(userId);
      if (cached && cached.expiresAtMs > Date.now()) {
        return cached.version;
      }
    }

    const version = await store.getCurrentKeyVersion(userId);

    if (keyVersionCacheTtlMs > 0) {
      cacheKeyVersion(userId, version);
    }

    return version;
  }

  async function issue(params: IssueParams): Promise<string> {
    const requestedTtl = parseExpiresIn(params.expiresIn ?? config.defaultExpiresIn ?? DEFAULT_EXPIRES_IN);
    const ttlSeconds = Math.min(requestedTtl, maxTtlSeconds);

    const nowSeconds = Math.floor(Date.now() / 1000);
    const expiresAtSeconds = nowSeconds + ttlSeconds;
    const notBeforeSeconds = params.notBefore !== undefined ? nowSeconds + parseExpiresIn(params.notBefore) : undefined;

    const keyVersion = await store.getCurrentKeyVersion(params.userId);
    const jti = generateJti();

    const masterKey = masterKeys.get(currentMasterKeyId)!;
    const userKey = await deriveUserKey({ masterKey, userId: params.userId, keyVersion });

    const claims = buildClaims({
      userId: params.userId,
      payload: params.payload ?? {},
      issuedAtSeconds: nowSeconds,
      expiresAtSeconds,
      ...(notBeforeSeconds !== undefined ? { notBeforeSeconds } : {}),
      ...(config.issuer !== undefined ? { issuer: config.issuer } : {}),
      ...(config.audience !== undefined ? { audience: config.audience } : {}),
    });

    const token = await encryptJwe(claims, userKey, {
      alg: EXPECTED_ALG,
      enc: EXPECTED_ENC,
      kid: currentMasterKeyId,
      uid: params.userId,
      kv: keyVersion,
      jti,
    });

    if (sessionStore) {
      await sessionStore.recordSession({
        jti,
        userId: params.userId,
        issuedAtSeconds: nowSeconds,
        expiresAtSeconds,
        ...(params.context !== undefined ? { context: params.context } : {}),
      });
    }

    return token;
  }

  async function verify(token: string): Promise<VerifyResult> {
    const header = peekHeader(token);

    const currentVersion = await getCachedKeyVersion(header.uid);
    if (currentVersion !== header.kv) {
      throw new TokenRevokedError("Token was issued under a key version that has been revoked.", "all-sessions");
    }

    if (await store.isRevoked(header.jti)) {
      throw new TokenRevokedError("Token has been revoked.", "session");
    }

    const masterKey = resolveMasterKey(masterKeys, header.kid);
    const userKey = await deriveUserKey({ masterKey, userId: header.uid, keyVersion: header.kv });

    const { payload } = await decryptJwe(token, userKey);

    validateClaims(payload, {
      ...(config.issuer !== undefined ? { issuer: config.issuer } : {}),
      ...(config.audience !== undefined ? { audience: config.audience } : {}),
      clockToleranceSeconds,
    });

    return {
      payload,
      jti: header.jti,
      userId: header.uid,
      keyVersion: header.kv,
      issuedAtSeconds: payload["iat"] as number,
      expiresAtSeconds: payload["exp"] as number,
    };
  }

  async function revokeSession(jti: string, options?: RevokeSessionOptions): Promise<void> {
    await store.revoke(jti, options?.ttlSeconds ?? maxTtlSeconds);
    await sessionStore?.removeSession(jti);
  }

  async function revokeAllSessions(userId: string): Promise<void> {
    await store.incrementKeyVersion(userId);
    keyVersionCache.delete(userId);
  }

  return { issue, verify, revokeSession, revokeAllSessions };
}
