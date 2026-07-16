export { createTokenService } from "./core/tokenService.js";
export type {
  IssueParams,
  RevokeSessionOptions,
  TokenService,
  TokenServiceConfig,
  VerifyResult,
} from "./core/tokenService.js";

export { generateMasterKey } from "./core/keygen.js";

export { createCsrfProtection } from "./core/csrf.js";
export type { CsrfConfig, CsrfProtection } from "./core/csrf.js";

export {
  ConfigurationError,
  StoreError,
  TokenError,
  TokenExpiredError,
  TokenInvalidError,
  TokenNotYetValidError,
  TokenRevokedError,
} from "./core/errors.js";

export { InMemoryStore } from "./stores/memory.js";
export { RedisRestStore } from "./stores/redis.js";
export type { RedisRestStoreConfig } from "./stores/redis.js";
export type { KeyVersionStore, RevocationStore, SessionMeta, SessionStore, TokenStore } from "./stores/types.js";

// InMemoryStore is the only store this package ships. It works everywhere
// (Node, edge, browser-adjacent runtimes — plain JS Maps, nothing platform-
// specific) but keeps state only in this process's memory: revocation does
// not survive a restart and is not shared across multiple instances. If you
// need persistence, implement KeyVersionStore/RevocationStore (stores/types.ts)
// against whatever you already run — see README/docs for the contract.
