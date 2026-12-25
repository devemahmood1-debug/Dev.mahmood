/**
 * @license
 * SPDX-License-Identifier: MIT
 */

export type KdfProfileId = 'interactive' | 'standard' | 'paranoid';

export interface KdfParams {
  id: KdfProfileId;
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

export const ROLE_PERMISSIONS: Record<AccountRole, Permission[]> = {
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
  enabled: boolean;
  lastStepUsed: number;
}

export interface AccountPrivatePayload {
  displayName: string;
  ed25519SecretKey: string; // base64url (32 bytes)
  mlDsa87SecretKey: string; // base64url (4896 bytes)
  x25519SecretKey: string; // base64url (32 bytes)
  mlKem1024SecretKey: string; // base64url (3168 bytes)
  totpSecret: string | null; // base32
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
  /** Hybrid public identity keys (safe to share for verification & PQ sealing) */
  publicKeys: {
    ed25519: string;
    mlDsa87: string;
    x25519: string;
    mlKem1024: string;
  };
  passwordWrap: KeyWrapRecord;
  recoveryWrap: RecoveryWrapRecord;
  encryptedPayload: CipherEnvelope;
  failedAttempts: number;
  lockedUntil: string | null;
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
  | 'ACCOUNT_DELETED';

export interface AuditEntry {
  index: number;
  timestamp: string;
  type: AuditEventType;
  actorId: string | null;
  detail: string;
  prevHash: string; // base64url SHA-512 of previous entry (or 'GENESIS')
  hash: string; // base64url SHA-512 of canonical entry content
  ed25519Sig?: string;
  mlDsa87Sig?: string;
}

export interface VaultState {
  schema: 'hisn-vault/v1';
  vaultId: string;
  createdAt: string;
  updatedAt: string;
  defaultKdfProfile: KdfProfileId;
  defaultCipherSuite: CipherSuiteId;
  /** Deterministic salt used exclusively for anti-enumeration dummy Argon2id runs */
  dummySalt: string;
  accounts: Record<string, AccountRecord>; // keyed by normalized username
  revokedTokenIds: Record<string, number>; // jti -> expiry epoch seconds
  auditLog: AuditEntry[];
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
}

export interface RegisterResult {
  account: AccountSummary;
  recoveryKey: string;
  sessionToken: string;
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
}

export interface SealedMessageBundle {
  schema: 'hisn-pq-sealed/v1';
  recipientUsername: string;
  recipientId: string;
  ephemeralX25519Public: string;
  mlKem1024Ciphertext: string;
  envelope: CipherEnvelope;
  createdAt: string;
}

export interface BackupBundle {
  schema: 'hisn-backup/v1';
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
  | 'BACKUP_INVALID';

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
