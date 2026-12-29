/**
 * @license
 * SPDX-License-Identifier: MIT
 */

export type KdfProfileId = 'interactive' | 'standard' | 'paranoid';

export interface KdfParams {
  id: KdfProfileId;
  alg?: 'argon2id';
  m: number; // KiB
  t: number; // iterations
  p: number; // parallelism
  labelAr: string;
  labelEn: string;
}

export type CipherSuiteId = 'cascade-aes256gcmsiv-xchacha20poly1305' | 'xchacha20-poly1305';

export type AccountRole = 'owner' | 'admin' | 'member' | 'viewer';

export type Permission =
  | 'accounts:admin'
  | 'accounts:read'
  | 'vault:read'
  | 'vault:write'
  | 'audit:read'
  | 'backup:export';

const ROLE_PERMISSION_ENTRIES: Record<AccountRole, Permission[]> = {
  owner: [
    'accounts:admin',
    'accounts:read',
    'vault:read',
    'vault:write',
    'audit:read',
    'backup:export',
  ],
  admin: ['accounts:admin', 'accounts:read', 'vault:read', 'vault:write', 'audit:read'],
  member: ['vault:read', 'vault:write'],
  viewer: ['vault:read'],
};

// The built-in authorization matrix is security policy, not consumer configuration.
// Freeze both each permission list and the containing role map at runtime.
for (const permissions of Object.values(ROLE_PERMISSION_ENTRIES)) {
  Object.freeze(permissions);
}

export const ROLE_PERMISSIONS: Readonly<Record<AccountRole, readonly Permission[]>> =
  Object.freeze(ROLE_PERMISSION_ENTRIES);

export interface CipherEnvelope {
  v: 1;
  suite: CipherSuiteId;
  /** base64url AES-256-GCM-SIV nonce (12 bytes) when using cascade mode */
  nInner?: string;
  /** base64url XChaCha20-Poly1305 nonce (24 bytes) */
  nOuter: string;
  /** base64url authenticated ciphertext */
  ct: string;
}

export interface KeyWrapRecord {
  kdf: {
    alg: 'argon2id';
    m: number;
    t: number;
    p: number;
    salt: string; // base64url 32 bytes
    profile: KdfProfileId;
  };
  authVerifier: string; // base64url 32 bytes (HKDF-derived, compared in constant time)
  wrappedDek: CipherEnvelope;
}

export interface RecoveryWrapRecord {
  salt: string; // base64url 32 bytes
  verifier: string; // base64url 32 bytes
  wrappedDek: CipherEnvelope;
  createdAt: string;
}

export interface TotpState {
  /** Display hint only — NEVER used as an authentication gate. */
  enabled: boolean;
  /** Legacy/compat field kept at -1 — NEVER read or populated for replay checks (encrypted payload.totpLastStepUsed is authoritative). */
  lastStepUsed: number;
}

export interface AccountPublicKeys {
  ed25519: string;
  mlDsa87: string;
  x25519: string;
  mlKem1024: string;
}

export interface AccountSelfCertificate {
  v: 1;
  vaultId: string;
  id: string;
  username: string;
  role: 'member';
  publicKeys: AccountPublicKeys;
  ed25519Sig: string;
  mlDsa87Sig: string;
}

export interface AccountPrivatePayload {
  /** Authoritative encrypted bindings verified on every unlock against plaintext record */
  accountId: string;
  username: string;
  vaultId: string;
  publicKeys: AccountPublicKeys;
  displayName: string;
  ed25519SecretKey: string; // base64url (32 bytes)
  mlDsa87SecretKey: string; // base64url (4896 bytes)
  x25519SecretKey: string; // base64url (32 bytes)
  mlKem1024SecretKey: string; // base64url (3168 bytes)
  totpSecret: string | null; // base32 — sole authoritative 2FA gate
  /** Pending TOTP secret awaiting live 6-digit confirmation before activation */
  pendingTotpSecret?: string | null;
  /** Authoritative replay-protection counter encrypted inside payload */
  totpLastStepUsed: number;
  /** Optional map of enrolled trusted device IDs -> Ed25519 public key (base64url) */
  trustedDevices?: Record<string, string>;
  secrets: Record<string, string>;
  notes: string;
}

export interface AccountRecord {
  id: string;
  username: string; // normalized NFC lowercase
  displayName: string;
  role: AccountRole;
  createdAt: string;
  updatedAt: string;
  /** Hybrid public identity keys (verified against encrypted payload + manifest or selfCert) */
  publicKeys: AccountPublicKeys;
  /** Self-signed certificate for unendorsed self-registered members (blocks key swapping & role flips) */
  selfCert?: AccountSelfCertificate;
  passwordWrap: KeyWrapRecord;
  recoveryWrap: RecoveryWrapRecord;
  encryptedPayload: CipherEnvelope;
  failedAttempts: number;
  lockedUntil: string | null;
  /** Display hint only — NEVER trusted as a security gate (payload.totpSecret is authoritative) */
  totp: TotpState;
  tokenVersion: number;
}

export type AuditEventType =
  | 'VAULT_INIT'
  | 'ACCOUNT_REGISTER'
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILED'
  | 'LOGIN_LOCKED'
  | 'TOKEN_REVOKED'
  | 'PASSWORD_CHANGED'
  | 'ACCOUNT_RECOVERED'
  | 'ROLE_CHANGED'
  | 'SECRET_UPDATED'
  | 'SECRET_DELETED'
  | 'TOTP_ENABLED'
  | 'TOTP_DISABLED'
  | 'PQ_MESSAGE_SEALED'
  | 'PQ_MESSAGE_UNSEALED'
  | 'BACKUP_EXPORTED'
  | 'BACKUP_IMPORTED'
  | 'ACCOUNT_DELETED'
  | 'OWNER_APPROVAL_ISSUED'
  | 'OWNER_APPROVAL_USED'
  | 'OWNER_APPROVAL_DENIED'
  | 'DEVICE_REGISTERED'
  | 'DEVICE_REVOKED'
  | 'POLICY_CONFIG_UPDATED'
  | 'AUDIT_CHECKPOINT_CREATED';

export interface AuditEntry {
  index: number;
  timestamp: string;
  type: AuditEventType;
  actorId: string | null;
  detail: string;
  prevHash: string; // base64url SHA-512 of previous entry (or 'GENESIS')
  /** Immutable flag hashed into the entry — prevents stripping signatures later */
  expectSig: boolean;
  hash: string; // base64url SHA-512 of canonical entry content
  ed25519Sig?: string;
  mlDsa87Sig?: string;
}

export interface SignedAuditCheckpoint {
  index: number; // index of the entry at headHash
  length: number; // minimum required auditLog length
  headHash: string; // SHA-512 hash at index
  signedCount: number; // minimum required number of hybrid-signed entries up to index
  signerId: string; // account id of the signer (root owner or acting account)
  timestamp: string;
  ed25519Sig: string;
  mlDsa87Sig: string;
}

export interface ManifestAccountGrant {
  id: string;
  username: string;
  role: AccountRole;
  publicKeys: AccountPublicKeys;
}

export interface SignedVaultManifest {
  v: 1;
  /** Monotonic version incremented on every manifest change (defeats replay when pinned externally) */
  version: number;
  vaultId: string;
  rootOwnerId: string;
  updatedAt: string;
  /** Hybrid-signed authority grants for privileged & root-managed accounts (owner/admin/viewer/endorsed members) */
  accountGrants: Record<string, ManifestAccountGrant>;
  /** Hybrid signature by the vault's root owner private keys */
  ed25519Sig: string;
  mlDsa87Sig: string;
}

export interface VaultState {
  schema: 'hisn-vault/v3';
  vaultId: string;
  createdAt: string;
  updatedAt: string;
  defaultKdfProfile: KdfProfileId;
  defaultCipherSuite: CipherSuiteId;
  /** Deterministic salt used exclusively for anti-enumeration dummy Argon2id runs */
  dummySalt: string;
  /** Anchored root owner identity (SHA-512 fingerprint can be pinned externally by host apps) */
  rootOwnerId: string | null;
  rootOwnerPublicKeys: AccountPublicKeys | null;
  /** Root-owner hybrid-signed manifest protecting roles & public keys */
  manifest: SignedVaultManifest | null;
  /** Archived public keys of deleted accounts so historical audit signatures remain verifiable */
  archivedPublicKeys: Record<string, { ed25519: string; mlDsa87: string }>;
  /** Latest hybrid-signed audit checkpoint preventing truncation & history rewrites */
  auditCheckpoint: SignedAuditCheckpoint | null;
  accounts: Record<string, AccountRecord>; // keyed by normalized username
  revokedTokenIds: Record<string, number>; // jti -> expiry epoch seconds
  /** Single-use consumed owner approval IDs -> expiry epoch seconds (optional for backwards compat) */
  usedApprovalIds?: Record<string, number>;
  /** Single-use consumed device proof challenge digests -> expiry epoch seconds (optional for backwards compat) */
  usedDeviceChallenges?: Record<string, number>;
  /** Optional persisted ABAC policy configuration with canonical SHA-512 hash and root-owner hybrid signatures */
  policyConfig?: PolicyConfigSnapshot | null;
  /**
   * Unsigned, hash-checked bootstrap policy payload permitted only on a pristine vault
   * before the first root owner is registered. It is converted to policyConfig atomically
   * with first-owner registration and must never coexist with accounts or a signed snapshot.
   */
  policyBootstrap?: PendingPolicyBootstrap | null;
  auditLog: AuditEntry[];
}

export type PolicyEffect = 'allow' | 'deny';

export interface AbacPolicy {
  id: string;
  description?: string;
  effect: PolicyEffect;
  /** Optional role filter */
  roles?: AccountRole[];
  /** Optional explicit account id filter */
  accountIds?: string[];
  /** Optional explicit username filter */
  usernames?: string[];
  /** Matches built-in or custom permission strings (supports trailing wildcard e.g. 'vault:*') */
  permissions?: string[];
  /** Optional resource filter (e.g. 'vault:finance', supports trailing wildcard) */
  resources?: string[];
  /** Optional action filter (e.g. 'read', 'write', 'delete') */
  actions?: string[];
  /** Optional trusted device filter (must match verified token deviceId claim) */
  deviceIds?: string[];
  /** Requires MFA/TOTP-verified session claim (`claims.mfa === true`) */
  requireMfa?: boolean;
  /** Optional ISO expiry timestamp for temporary grants */
  expiresAt?: string;
  /** Blocks execution with `PENDING_OWNER_APPROVAL` until a signed single-use owner approval token is presented */
  requireOwnerApproval?: boolean;
}

export interface PolicyConfigSnapshot {
  v: 1;
  version: number;
  hash: string; // base64url SHA-512 of canonical sorted policies
  updatedAt: string;
  policies: AbacPolicy[];
  signerId: string;
  ed25519Sig: string;
  mlDsa87Sig: string;
}

/**
 * Pre-owner policy configuration for a newly initialized vault.
 * The hash detects accidental/canonical corruption, not malicious storage rewriting;
 * the root owner signs this exact policy set during first-account registration.
 */
export interface PendingPolicyBootstrap {
  v: 1;
  hash: string; // base64url SHA-512 of canonical sorted policies
  policies: AbacPolicy[];
}

export interface AccountSummary {
  id: string;
  username: string;
  displayName: string;
  role: AccountRole;
  permissions: Permission[];
  createdAt: string;
  updatedAt: string;
  failedAttempts: number;
  lockedUntil: string | null;
  totpEnabled: boolean;
  kdfProfile: KdfProfileId;
  cipherSuite: CipherSuiteId;
  publicKeys: {
    ed25519Fingerprint: string;
    mlDsa87Fingerprint: string;
    x25519Fingerprint: string;
    mlKem1024Fingerprint: string;
  };
}

export interface SessionClaims {
  v: 1;
  iss: string; // vaultId
  jti: string;
  sub: string; // account id
  username: string;
  role: AccountRole;
  permissions: Permission[];
  tokenVersion: number;
  iat: number; // epoch seconds
  exp: number; // epoch seconds
  /** True ONLY when the issuing authentication actually verified TOTP against encrypted payload.totpSecret */
  mfa?: boolean;
  /** Epoch seconds when MFA was actually verified (present ONLY when mfa === true) */
  mfaAt?: number;
  /** MFA factor verified (present ONLY when mfa === true) */
  mfaMethod?: 'totp';
  /** Set ONLY when the device proved possession of an enrolled trusted device Ed25519 private key */
  deviceId?: string;
}

export interface DeviceChallenge {
  /** Fresh per-call opaque UUID v4 identifying this challenge (does not reveal accountId) */
  challengeId: string;
  vaultId: string;
  deviceId: string;
  /** 32-byte CSPRNG random challenge encoded as base64url */
  challenge: string;
  issuedAt: number; // epoch seconds
  expiresAt: number; // epoch seconds
}

/**
 * Internal challenge record stored inside `ChallengeStore`.
 * Retains the authoritative `accountId` binding strictly inside the store
 * so public `DeviceChallenge` responses never leak stable account identifiers.
 */
export interface StoredDeviceChallenge extends DeviceChallenge {
  accountId: string;
}

export interface OwnerApprovalToken {
  schema: 'hisn-approval/v1';
  approvalId: string; // UUID v4, single-use
  vaultId: string;
  ownerId: string;
  requesterId: string;
  permission: string;
  resource?: string;
  action?: string;
  iat: number; // epoch seconds
  exp: number; // epoch seconds
  ed25519Sig: string;
  mlDsa87Sig: string;
}

export interface RegisterResult {
  account: AccountSummary;
  recoveryKey: string;
  sessionToken: string;
  /** Pin this SHA-512 fingerprint in your host app if this is the first (root owner) account */
  rootFingerprint: string | null;
  manifestVersion: number | null;
}

export interface LoginResult {
  account: AccountSummary;
  sessionToken: string;
  claims: SessionClaims;
}

export interface VerifiedSession {
  valid: true;
  claims: SessionClaims;
  account: AccountSummary;
  signaturesVerified: {
    ed25519: true;
    mlDsa87: true;
  };
  manifestVerified: boolean;
  manifestVersion: number | null;
}

export interface VaultIntegrityResult {
  valid: boolean;
  rootFingerprint: string | null;
  manifestVersion: number | null;
  pinnedMatch: boolean | null;
  manifestValid: boolean;
  auditValid: boolean;
  /** True only when the audit log is valid AND has zero unanchored tail entries after the latest verified checkpoint. */
  anchored: boolean;
  /** Index of the latest verified hybrid-signed audit checkpoint, or null if none. */
  latestCheckpointIndex: number | null;
  /** Number of audit entries appended after the latest verified checkpoint. */
  unanchoredTailCount: number;
  /** Non-fatal integrity warnings (for example, unanchored audit tail entries). */
  warnings: string[];
  issues: string[];
}

export interface SealedMessageBundleV1 {
  schema: 'hisn-pq-sealed/v1';
  recipientUsername: string;
  recipientId: string;
  ephemeralX25519Public: string;
  mlKem1024Ciphertext: string;
  envelope: CipherEnvelope;
  createdAt: string;
}

export interface SealedSenderSignature {
  senderId: string;
  senderUsername: string;
  ed25519Sig: string;
  mlDsa87Sig: string;
}

export interface SealedMessageBundleV2 {
  schema: 'hisn-pq-sealed/v2';
  recipientUsername: string;
  recipientId: string;
  ephemeralX25519Public: string;
  mlKem1024Ciphertext: string;
  envelope: CipherEnvelope;
  createdAt: string;
  /** Optional hybrid sender signature binding schema, recipient, KEM fields, envelope, and timestamp. */
  senderSignature?: SealedSenderSignature;
}

export type SealedMessageBundle = SealedMessageBundleV1 | SealedMessageBundleV2;

export interface UnsealResult {
  message: string;
  schema: 'hisn-pq-sealed/v1' | 'hisn-pq-sealed/v2';
  senderVerified: boolean;
  senderId: string | null;
  senderUsername: string | null;
}

export interface BackupImportOptions {
  externalCheckpoint?: SignedAuditCheckpoint;
  minManifestVersion?: number;
  expectedRootFingerprint?: string;
}

export interface BackupBundle {
  schema: 'hisn-backup/v3';
  vaultId: string;
  exportedAt: string;
  kdf: {
    alg: 'argon2id';
    m: number;
    t: number;
    p: number;
    salt: string;
    profile: KdfProfileId;
  };
  integritySha512: string;
  envelope: CipherEnvelope;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  signedEntries: number;
  checkpointVerified: boolean;
  /** Index of the latest verified hybrid-signed checkpoint, or null if none */
  latestCheckpointIndex?: number | null;
  /** Number of entries appended AFTER the latest verified checkpoint (unanchored tail) */
  unanchoredTailCount?: number;
  brokenAtIndex: number | null;
  reason: string | null;
}

export interface SelfTestResult {
  id: string;
  nameAr: string;
  category: string;
  passed: boolean;
  durationMs: number;
  detail: string;
}

export interface StorageAdapter {
  read(): Promise<VaultState | null>;
  write(state: VaultState): Promise<void>;
  clear(): Promise<void>;
  /**
   * Executes a read -> modify -> write transaction under an exclusive lock
   * (cross-process OS lockfile in Node.js, async mutex in Memory/IndexedDB).
   */
  withLock<T>(fn: () => Promise<T>): Promise<T>;
}

export type HisnErrorCode =
  | 'INVALID_INPUT'
  | 'WEAK_PASSWORD'
  | 'USER_EXISTS'
  | 'AUTH_FAILED'
  | 'ACCOUNT_LOCKED'
  | 'TOTP_REQUIRED'
  | 'TOTP_INVALID'
  | 'TOKEN_INVALID'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CRYPTO_INTEGRITY'
  | 'RECOVERY_FAILED'
  | 'BACKUP_INVALID'
  | 'LOCK_TIMEOUT'
  | 'CAPACITY_EXCEEDED'
  | 'APPROVAL_REQUIRED';

export class HisnError extends Error {
  public readonly code: HisnErrorCode;

  constructor(code: HisnErrorCode, message: string) {
    super(message);
    this.name = 'HisnError';
    this.code = code;
  }
}

export interface PasswordAssessment {
  score: number; // 0..4
  entropyBits: number;
  length: number;
  acceptable: boolean;
  issues: string[];
}
