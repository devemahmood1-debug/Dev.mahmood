/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import {
  KDF_PROFILES,
  assessPassword,
  assertValidKdfParams,
  base64UrlToBytes,
  buildOtpAuthUri,
  bytesToBase64Url,
  bytesToUtf8,
  constantTimeEqual,
  decryptEnvelope,
  deriveDekSubkeys,
  derivePasswordKeys,
  encryptEnvelope,
  expandDomainKeys,
  generateHybridIdentityKeys,
  generateRecoveryKey,
  generateTotpSecret,
  hybridKemDecapsulate,
  hybridKemEncapsulate,
  hybridSign,
  hybridVerify,
  keyFingerprint,
  parseRecoveryKey,
  randomBytes,
  rootOwnerFingerprint,
  sha512Base64Url,
  utf8ToBytes,
  uuidV4,
  verifyTotpCode,
  zeroize,
} from './crypto.ts';
import {
  AccountPrivatePayload,
  AccountPublicKeys,
  AccountRecord,
  AccountRole,
  AccountSelfCertificate,
  AccountSummary,
  AuditEntry,
  AuditEventType,
  AuditVerificationResult,
  BackupBundle,
  CipherEnvelope,
  CipherSuiteId,
  HisnError,
  KdfProfileId,
  KeyWrapRecord,
  LoginResult,
  ManifestAccountGrant,
  OwnerApprovalToken,
  Permission,
  ROLE_PERMISSIONS,
  RecoveryWrapRecord,
  RegisterResult,
  SealedMessageBundle,
  SessionClaims,
  SignedAuditCheckpoint,
  SignedVaultManifest,
  StorageAdapter,
  VaultIntegrityResult,
  VaultState,
  VerifiedSession,
} from './types.ts';
import {
  AuditExportReport,
  appendAuditEntry,
  buildAuditExportReport,
  verifyAuditLogState,
} from './audit/audit-engine.ts';
import { DeviceChallenge, DeviceProof, SessionEngine } from './authentication/session-engine.ts';
import { TotpEngine } from './authentication/totp-engine.ts';
import { PermissionEngine } from './authorization/permission-engine.ts';
import { AbacPolicy, AccessDecision, PolicyEngine } from './authorization/policy-engine.ts';
import { SecurityHealthReport, buildSecurityHealthReport } from './health.ts';
import { normalizeDeviceId } from './identity/identity-validator.ts';
import { IntegrityEngine } from './integrity/integrity-engine.ts';
import { KeyManager } from './keys/key-manager.ts';
import { VaultEngine } from './vault/vault-engine.ts';
import {
  CRYPTO_KEY_LENGTHS,
  MAX_VAULT_FILE_BYTES,
  pruneRevokedTokens,
  validateCipherEnvelopeShape,
  validateVaultStateSchema,
} from './validation.ts';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
const MAX_SECRET_KEY_LEN = 128;
const MAX_SECRET_VAL_LEN = 64 * 1024;
const MAX_SEALED_MESSAGE_BYTES = 1024 * 1024;
const MAX_BACKUP_CIPHERTEXT_BASE64_CHARS = Math.ceil((MAX_VAULT_FILE_BYTES + 64) * 4 / 3);
const MAX_SEALED_CIPHERTEXT_BASE64_CHARS = Math.ceil((MAX_SEALED_MESSAGE_BYTES + 32) * 4 / 3);
const UUID_V4_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const MAX_FAILED_BEFORE_LOCK = 5;
const BASE_LOCK_SECONDS = 30;
const MAX_LOCK_SECONDS = 3600;
const DEFAULT_TOKEN_TTL_SECONDS = 3600;

export interface HisnCoreOptions {
  storage: StorageAdapter;
  defaultKdfProfile?: KdfProfileId;
  defaultCipherSuite?: CipherSuiteId;
  minPasswordLength?: number;
  /**
   * Optional SHA-512 fingerprint of the root owner's Ed25519 + ML-DSA-87 public keys.
   * Pinning this outside the vault detects full vault replacement or root-key tampering.
   */
  expectedRootFingerprint?: string;
  /**
   * Optional minimum monotonic manifest version persisted outside the vault.
   * Defeats manifest/role rollback attacks (e.g. a demoted admin restoring an old vault.json).
   */
  minManifestVersion?: number;
}

export interface AuthorityCredentials {
  username: string;
  password: string;
  totpCode?: string;
}

export interface RegisterInput {
  username: string;
  password: string;
  displayName?: string;
  /**
   * Forced to 'owner' for the very first account.
   * For subsequent accounts, defaults to 'member'; assigning any other role
   * strictly requires verified `authority` credentials of the root owner.
   */
  role?: AccountRole;
  authority?: AuthorityCredentials;
  kdfProfile?: KdfProfileId;
  cipherSuite?: CipherSuiteId;
  allowWeakPassword?: boolean;
  ttlSeconds?: number;
}

export interface LoginInput {
  username: string;
  password: string;
  totpCode?: string;
  ttlSeconds?: number;
  /** Optional Ed25519 proof-of-possession of a previously enrolled trusted device key */
  deviceProof?: DeviceProof;
}

export interface AuthorizationContext {
  resource?: string;
  action?: string;
  ownerApproval?: OwnerApprovalToken;
}

interface UnlockedAccount {
  record: AccountRecord;
  dek: Uint8Array;
  payload: AccountPrivatePayload;
  edSecret: Uint8Array;
  pqSecret: Uint8Array;
  /** Authoritative: true ONLY when TOTP verification actually ran and succeeded */
  mfaVerified: boolean;
  /** Authoritative: set ONLY after verifying Ed25519 proof of an enrolled trusted device key */
  verifiedDeviceId?: string;
}

function assertSafeKey(key: string, label: string): string {
  if (typeof key !== 'string') {
    throw new HisnError('INVALID_INPUT', `${label} غير صالح.`);
  }
  if (key.length > 512) {
    throw new HisnError('INVALID_INPUT', `${label} يتجاوز الحد الأقصى قبل التطبيع.`);
  }
  const trimmed = key.normalize('NFC').trim();
  if (!trimmed || FORBIDDEN_KEYS.has(trimmed)) {
    throw new HisnError('INVALID_INPUT', `${label} غير مسموح به.`);
  }
  return trimmed;
}

function normalizeUsername(raw: string): string {
  if (typeof raw !== 'string') {
    throw new HisnError('INVALID_INPUT', 'اسم المستخدم غير صالح.');
  }
  if (raw.length > 256) {
    throw new HisnError('INVALID_INPUT', 'اسم المستخدم أطول من الحد المسموح قبل التطبيع.');
  }
  const normalized = raw.normalize('NFC').trim().toLowerCase();
  if (!USERNAME_PATTERN.test(normalized) || FORBIDDEN_KEYS.has(normalized)) {
    throw new HisnError(
      'INVALID_INPUT',
      'يجب أن يتكون اسم المستخدم من 3 إلى 32 حرفاً إنجليزياً صغيراً أو أرقاماً أو (._-).',
    );
  }
  return normalized;
}

function publicKeysEqual(a: AccountPublicKeys, b: AccountPublicKeys): boolean {
  return (
    constantTimeEqual(utf8ToBytes(a.ed25519), utf8ToBytes(b.ed25519)) &&
    constantTimeEqual(utf8ToBytes(a.mlDsa87), utf8ToBytes(b.mlDsa87)) &&
    constantTimeEqual(utf8ToBytes(a.x25519), utf8ToBytes(b.x25519)) &&
    constantTimeEqual(utf8ToBytes(a.mlKem1024), utf8ToBytes(b.mlKem1024))
  );
}


function canonicalManifestContent(m: Omit<SignedVaultManifest, 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array {
  const sortedKeys = Object.keys(m.accountGrants).sort();
  const orderedGrants = sortedKeys.map((k) => {
    const g = m.accountGrants[k];
    return [
      g.id,
      g.username,
      g.role,
      g.publicKeys.ed25519,
      g.publicKeys.mlDsa87,
      g.publicKeys.x25519,
      g.publicKeys.mlKem1024,
    ];
  });
  return utf8ToBytes(JSON.stringify([m.v, m.version, m.vaultId, m.rootOwnerId, m.updatedAt, orderedGrants]));
}

function canonicalSelfCertContent(c: Omit<AccountSelfCertificate, 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array {
  return utf8ToBytes(
    JSON.stringify([
      c.v,
      c.vaultId,
      c.id,
      c.username,
      c.role,
      c.publicKeys.ed25519,
      c.publicKeys.mlDsa87,
      c.publicKeys.x25519,
      c.publicKeys.mlKem1024,
    ]),
  );
}


function dekWrapAad(accountId: string, purpose: 'password' | 'recovery'): string {
  return `dek-wrap:${accountId}:${purpose}`;
}

function payloadAad(accountId: string): string {
  return `account-payload:${accountId}`;
}

function toSummary(record: AccountRecord): AccountSummary {
  return {
    id: record.id,
    username: record.username,
    displayName: record.displayName,
    role: record.role,
    permissions: [...ROLE_PERMISSIONS[record.role]],
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
    failedAttempts: record.failedAttempts,
    lockedUntil: record.lockedUntil,
    totpEnabled: record.totp.enabled,
    kdfProfile: record.passwordWrap.kdf.profile,
    cipherSuite: record.encryptedPayload.suite,
    publicKeys: {
      ed25519Fingerprint: keyFingerprint(record.publicKeys.ed25519),
      mlDsa87Fingerprint: keyFingerprint(record.publicKeys.mlDsa87),
      x25519Fingerprint: keyFingerprint(record.publicKeys.x25519),
      mlKem1024Fingerprint: keyFingerprint(record.publicKeys.mlKem1024),
    },
  };
}


export class HisnCore {
  private readonly storage: StorageAdapter;
  private readonly defaultKdfProfile: KdfProfileId;
  private readonly defaultCipherSuite: CipherSuiteId;
  private readonly minPasswordLength: number;
  private readonly expectedRootFingerprint: string | null;
  private readonly minManifestVersion: number | null;
  public readonly policy: PolicyEngine = new PolicyEngine();
  private readonly permissionEngine: PermissionEngine = new PermissionEngine(this.policy);
  private readonly sessionEngine: SessionEngine = new SessionEngine();
  private readonly totpEngine: TotpEngine = new TotpEngine();
  private readonly keyManager: KeyManager = new KeyManager();
  private readonly vaultEngine: VaultEngine = new VaultEngine();
  private readonly integrityEngine: IntegrityEngine = new IntegrityEngine();

  constructor(options: HisnCoreOptions) {
    this.storage = options.storage;
    this.defaultKdfProfile = options.defaultKdfProfile ?? 'standard';
    this.defaultCipherSuite = options.defaultCipherSuite ?? 'cascade-aes256gcmsiv-xchacha20poly1305';
    this.minPasswordLength = options.minPasswordLength ?? 12;
    this.expectedRootFingerprint = options.expectedRootFingerprint ?? null;
    this.minManifestVersion =
      typeof options.minManifestVersion === 'number' && Number.isInteger(options.minManifestVersion)
        ? options.minManifestVersion
        : null;
  }

  async isInitialized(): Promise<boolean> {
    return (await this.storage.read()) !== null;
  }

  private createInitialState(options?: { kdfProfile?: KdfProfileId; cipherSuite?: CipherSuiteId }): VaultState {
    const now = new Date().toISOString();
    const state: VaultState = {
      schema: 'hisn-vault/v3',
      vaultId: uuidV4(),
      createdAt: now,
      updatedAt: now,
      defaultKdfProfile: options?.kdfProfile ?? this.defaultKdfProfile,
      defaultCipherSuite: options?.cipherSuite ?? this.defaultCipherSuite,
      dummySalt: bytesToBase64Url(randomBytes(32)),
      rootOwnerId: null,
      rootOwnerPublicKeys: null,
      manifest: null,
      archivedPublicKeys: {},
      auditCheckpoint: null,
      accounts: {},
      revokedTokenIds: {},
      auditLog: [],
    };
    this.appendAudit(state, 'VAULT_INIT', null, `vault=${state.vaultId} suite=${state.defaultCipherSuite}`);
    return state;
  }

  async init(options?: { kdfProfile?: KdfProfileId; cipherSuite?: CipherSuiteId }): Promise<VaultState> {
    return this.storage.withLock(async () => {
      const existing = await this.storage.read();
      if (existing) {
        return existing;
      }
      const state = this.createInitialState(options);
      await this.storage.write(state);
      return state;
    });
  }

  private async ensureStateUnlocked(): Promise<VaultState> {
    const existing = await this.storage.read();
    if (existing) return existing;
    const state = this.createInitialState();
    await this.storage.write(state);
    return state;
  }

  private getAccountByUsername(state: VaultState, username: string): AccountRecord | null {
    if (!Object.hasOwn(state.accounts, username)) return null;
    return state.accounts[username];
  }

  private getAccountById(state: VaultState, accountId: string): AccountRecord | null {
    for (const acc of Object.values(state.accounts)) {
      if (acc.id === accountId) return acc;
    }
    return null;
  }


  private verifyRootPin(state: VaultState): { rootFp: string | null; pinnedMatch: boolean | null } {
    if (!state.rootOwnerPublicKeys) {
      return this.expectedRootFingerprint
        ? { rootFp: null, pinnedMatch: false }
        : { rootFp: null, pinnedMatch: null };
    }
    const rootFp = rootOwnerFingerprint(state.rootOwnerPublicKeys.ed25519, state.rootOwnerPublicKeys.mlDsa87);
    if (!this.expectedRootFingerprint) {
      return { rootFp, pinnedMatch: null };
    }
    const match = constantTimeEqual(utf8ToBytes(rootFp), utf8ToBytes(this.expectedRootFingerprint));
    return { rootFp, pinnedMatch: match };
  }

  private createSelfCertificate(
    vaultId: string,
    id: string,
    username: string,
    publicKeys: AccountPublicKeys,
    edSecret: Uint8Array,
    pqSecret: Uint8Array,
  ): AccountSelfCertificate {
    const base: Omit<AccountSelfCertificate, 'ed25519Sig' | 'mlDsa87Sig'> = {
      v: 1,
      vaultId,
      id,
      username,
      role: 'member',
      publicKeys: { ...publicKeys },
    };
    const sigs = hybridSign(canonicalSelfCertContent(base), edSecret, pqSecret);
    return {
      ...base,
      ed25519Sig: bytesToBase64Url(sigs.ed25519Sig),
      mlDsa87Sig: bytesToBase64Url(sigs.mlDsa87Sig),
    };
  }

  private verifySelfCertificate(state: VaultState, acc: AccountRecord): boolean {
    const cert = acc.selfCert;
    if (!cert || cert.v !== 1) return false;
    if (
      cert.vaultId !== state.vaultId ||
      cert.id !== acc.id ||
      cert.username !== acc.username ||
      cert.role !== 'member' ||
      acc.role !== 'member' ||
      !publicKeysEqual(cert.publicKeys, acc.publicKeys)
    ) {
      return false;
    }
    const check = hybridVerify(
      canonicalSelfCertContent({
        v: cert.v,
        vaultId: cert.vaultId,
        id: cert.id,
        username: cert.username,
        role: cert.role,
        publicKeys: cert.publicKeys,
      }),
      base64UrlToBytes(cert.ed25519Sig),
      base64UrlToBytes(cert.mlDsa87Sig),
      base64UrlToBytes(acc.publicKeys.ed25519),
      base64UrlToBytes(acc.publicKeys.mlDsa87),
    );
    return check.ed25519 && check.mlDsa87;
  }

  private signManifest(
    state: VaultState,
    rootSigner: { id: string; edSecret: Uint8Array; pqSecret: Uint8Array },
    upsertUsernames: string[] = [],
  ): SignedVaultManifest {
    const nextVersion = (state.manifest?.version ?? 0) + 1;
    // Preserve existing root-signed grants for active accounts and refresh/add requested ones
    const accountGrants: Record<string, ManifestAccountGrant> = {};
    if (state.manifest) {
      for (const [uname, grant] of Object.entries(state.manifest.accountGrants)) {
        if (Object.hasOwn(state.accounts, uname) && state.accounts[uname].id === grant.id) {
          accountGrants[uname] = { ...grant, publicKeys: { ...grant.publicKeys } };
        }
      }
    }
    for (const acc of Object.values(state.accounts)) {
      if (acc.role === 'owner' || acc.role === 'admin' || acc.role === 'viewer' || upsertUsernames.includes(acc.username)) {
        accountGrants[acc.username] = {
          id: acc.id,
          username: acc.username,
          role: acc.role,
          publicKeys: { ...acc.publicKeys },
        };
      }
    }
    const base: Omit<SignedVaultManifest, 'ed25519Sig' | 'mlDsa87Sig'> = {
      v: 1,
      version: nextVersion,
      vaultId: state.vaultId,
      rootOwnerId: rootSigner.id,
      updatedAt: new Date().toISOString(),
      accountGrants,
    };
    const sigs = hybridSign(canonicalManifestContent(base), rootSigner.edSecret, rootSigner.pqSecret);
    return {
      ...base,
      ed25519Sig: bytesToBase64Url(sigs.ed25519Sig),
      mlDsa87Sig: bytesToBase64Url(sigs.mlDsa87Sig),
    };
  }

  private verifyManifestInternal(state: VaultState): { valid: boolean; reason: string | null } {
    const pin = this.verifyRootPin(state);
    if (pin.pinnedMatch === false) {
      return { valid: false, reason: 'بصمة المالك الجذري (Root Owner Fingerprint) لا تطابق البصمة المثبتة.' };
    }

    const hasAccounts = Object.keys(state.accounts).length > 0;
    if (!hasAccounts && !state.rootOwnerId) {
      return { valid: true, reason: null };
    }

    if (!state.manifest || !state.rootOwnerId || !state.rootOwnerPublicKeys) {
      return { valid: false, reason: 'مانيفست سلامة الخزنة أو مفتاح المالك الجذري مفقود.' };
    }

    const m = state.manifest;
    if (
      m.v !== 1 ||
      !Number.isInteger(m.version) ||
      m.version < 1 ||
      m.vaultId !== state.vaultId ||
      m.rootOwnerId !== state.rootOwnerId
    ) {
      return { valid: false, reason: 'إصدار المانيفست أو معرّف الخزنة غير صالح.' };
    }

    // CRITICAL FIX #4: reject rolled-back / replayed old manifest versions!
    if (this.minManifestVersion !== null && m.version < this.minManifestVersion) {
      return {
        valid: false,
        reason: `إصدار المانيفست (${m.version}) أقدم من الحد الأدنى المثبت (${this.minManifestVersion}) — تم كشف محاولة إعادة تشغيل مانيفست قديم.`,
      };
    }

    const sigCheck = hybridVerify(
      canonicalManifestContent({
        v: m.v,
        version: m.version,
        vaultId: m.vaultId,
        rootOwnerId: m.rootOwnerId,
        updatedAt: m.updatedAt,
        accountGrants: m.accountGrants,
      }),
      base64UrlToBytes(m.ed25519Sig),
      base64UrlToBytes(m.mlDsa87Sig),
      base64UrlToBytes(state.rootOwnerPublicKeys.ed25519),
      base64UrlToBytes(state.rootOwnerPublicKeys.mlDsa87),
    );
    if (!sigCheck.ed25519 || !sigCheck.mlDsa87) {
      return { valid: false, reason: 'فشل التحقق من التوقيع الهجين لمانيفست صلاحيات الخزنة.' };
    }

    const rootAcc = this.getAccountById(state, state.rootOwnerId);
    if (!rootAcc) {
      return { valid: false, reason: 'سجل حساب المالك الجذري مفقود رغم بقاء rootOwnerId والمانيفست؛ تُرفض الخزنة.' };
    }
    if (rootAcc.role !== 'owner' || !publicKeysEqual(rootAcc.publicKeys, state.rootOwnerPublicKeys)) {
      return { valid: false, reason: 'تم تعديل دور أو مفاتيح المالك الجذري داخل ملف الخزنة.' };
    }

    const rootGrant = m.accountGrants[rootAcc.username];
    if (
      !rootGrant ||
      rootGrant.id !== rootAcc.id ||
      rootGrant.role !== 'owner' ||
      !publicKeysEqual(rootGrant.publicKeys, rootAcc.publicKeys)
    ) {
      return { valid: false, reason: 'منحة المالك الجذري مفقودة أو لا تطابق سجل المالك داخل المانيفست الموقّع.' };
    }

    // CRITICAL FIX #3: Verify EVERY account (owner, admin, viewer, AND member) public keys & role!
    for (const acc of Object.values(state.accounts)) {
      if (Object.hasOwn(m.accountGrants, acc.username)) {
        const grant = m.accountGrants[acc.username];
        if (grant.id !== acc.id || grant.role !== acc.role || !publicKeysEqual(grant.publicKeys, acc.publicKeys)) {
          return {
            valid: false,
            reason: `عدم تطابق في دور أو مفاتيح الحساب (@${acc.username}) مع المانيفست الموقّع.`,
          };
        }
      } else {
        // Unendorsed account MUST be 'member' with a valid hybrid self-signed certificate
        if (acc.role !== 'member' || !this.verifySelfCertificate(state, acc)) {
          return {
            valid: false,
            reason: `الحساب (@${acc.username}) يفتقر لتوقيع المانيفست أو الشهادة الذاتية الصالحة (تعديل محتمل في الدور أو المفاتيح العامة).`,
          };
        }
      }
    }

    // Reject dangling grants: deleting an endorsed account without a root-signed manifest update
    // must not leave the old grant silently trusted.
    for (const [username, grant] of Object.entries(m.accountGrants)) {
      const acc = this.getAccountByUsername(state, username);
      if (
        !acc ||
        acc.id !== grant.id ||
        acc.role !== grant.role ||
        !publicKeysEqual(acc.publicKeys, grant.publicKeys)
      ) {
        return {
          valid: false,
          reason: `منحة المانيفست للحساب (@${username}) لا تقابل حساباً حياً مطابقاً؛ قد يكون السجل حُذف دون إعادة توقيع المانيفست.`,
        };
      }
    }

    return { valid: true, reason: null };
  }

  private assertManifestValid(state: VaultState): void {
    const check = this.verifyManifestInternal(state);
    if (!check.valid) {
      throw new HisnError('CRYPTO_INTEGRITY', check.reason ?? 'فشل التحقق من سلامة مانيفست الخزنة.');
    }
  }

  private assertAccountIdentityValid(state: VaultState, acc: AccountRecord): void {
    this.assertManifestValid(state);
    if (state.manifest && Object.hasOwn(state.manifest.accountGrants, acc.username)) {
      const grant = state.manifest.accountGrants[acc.username];
      if (grant.id !== acc.id || grant.role !== acc.role || !publicKeysEqual(grant.publicKeys, acc.publicKeys)) {
        throw new HisnError('CRYPTO_INTEGRITY', `بيانات أو مفاتيح الحساب (@${acc.username}) لا تطابق المانيفست الموقّع.`);
      }
      return;
    }
    if (acc.role !== 'member' || !this.verifySelfCertificate(state, acc)) {
      throw new HisnError('CRYPTO_INTEGRITY', `شهادة مفاتيح الحساب (@${acc.username}) غير صالحة.`);
    }
  }

  private appendAudit(
    state: VaultState,
    type: AuditEventType,
    actorId: string | null,
    detail: string,
    signer?: { ed25519Secret: Uint8Array; mlDsa87Secret: Uint8Array },
  ): AuditEntry {
    return appendAuditEntry(state, type, actorId, detail, signer);
  }

  private async buildPasswordWrap(
    dek: Uint8Array,
    password: string,
    accountId: string,
    profileId: KdfProfileId,
    suite: CipherSuiteId,
  ): Promise<KeyWrapRecord> {
    const kdf = KDF_PROFILES[profileId];
    if (!kdf) {
      throw new HisnError('CRYPTO_INTEGRITY', 'ملف قوة Argon2id في سجل الحساب غير صالح.');
    }
    assertValidKdfParams(kdf);
    const salt = randomBytes(32);
    const derived = await derivePasswordKeys(password, salt, kdf, `pw:${accountId}`);
    try {
      const wrappedDek = encryptEnvelope(dek, derived, dekWrapAad(accountId, 'password'), suite);
      return {
        kdf: {
          alg: 'argon2id',
          m: kdf.m,
          t: kdf.t,
          p: kdf.p,
          salt: bytesToBase64Url(salt),
          profile: profileId,
        },
        authVerifier: bytesToBase64Url(derived.authVerifier),
        wrappedDek,
      };
    } finally {
      zeroize(derived.aesSivKey, derived.xchachaKey, derived.authVerifier, salt);
    }
  }

  private buildRecoveryWrap(
    dek: Uint8Array,
    recoveryRaw: Uint8Array,
    accountId: string,
    suite: CipherSuiteId,
  ): RecoveryWrapRecord {
    const salt = randomBytes(32);
    const derived = expandDomainKeys(recoveryRaw, salt, `recovery:${accountId}`);
    try {
      const wrappedDek = encryptEnvelope(dek, derived, dekWrapAad(accountId, 'recovery'), suite);
      return {
        salt: bytesToBase64Url(salt),
        verifier: bytesToBase64Url(derived.authVerifier),
        wrappedDek,
        createdAt: new Date().toISOString(),
      };
    } finally {
      zeroize(derived.aesSivKey, derived.xchachaKey, derived.authVerifier, salt);
    }
  }

  private encryptPayload(
    dek: Uint8Array,
    payload: AccountPrivatePayload,
    accountId: string,
    suite: CipherSuiteId,
  ): CipherEnvelope {
    const subkeys = deriveDekSubkeys(dek, accountId);
    const raw = utf8ToBytes(JSON.stringify(payload));
    try {
      return encryptEnvelope(raw, subkeys, payloadAad(accountId), suite);
    } finally {
      zeroize(subkeys.aesSivKey, subkeys.xchachaKey, raw);
    }
  }

  private decryptAndVerifyPayload(
    state: VaultState,
    dek: Uint8Array,
    record: AccountRecord,
  ): AccountPrivatePayload {
    const subkeys = deriveDekSubkeys(dek, record.id);
    let raw: Uint8Array | null = null;
    try {
      raw = decryptEnvelope(record.encryptedPayload, subkeys, payloadAad(record.id));
      const payload = JSON.parse(bytesToUtf8(raw)) as AccountPrivatePayload;

      if (
        payload.accountId !== record.id ||
        payload.username !== record.username ||
        payload.vaultId !== state.vaultId ||
        !payload.publicKeys ||
        !publicKeysEqual(payload.publicKeys, record.publicKeys)
      ) {
        throw new HisnError('CRYPTO_INTEGRITY', 'تم اكتشاف تعديل في معرّف الحساب أو مفاتيحه العامة داخل ملف الخزنة.');
      }

      return payload;
    } finally {
      zeroize(subkeys.aesSivKey, subkeys.xchachaKey, raw);
    }
  }

  private async unwrapDekWithPassword(record: AccountRecord, password: string): Promise<Uint8Array | null> {
    assertValidKdfParams(record.passwordWrap?.kdf);
    const salt = base64UrlToBytes(record.passwordWrap.kdf.salt);
    const derived = await derivePasswordKeys(password, salt, record.passwordWrap.kdf, `pw:${record.id}`);
    try {
      const expected = base64UrlToBytes(record.passwordWrap.authVerifier);
      if (!constantTimeEqual(derived.authVerifier, expected)) {
        return null;
      }
      return decryptEnvelope(record.passwordWrap.wrappedDek, derived, dekWrapAad(record.id, 'password'));
    } catch {
      return null;
    } finally {
      zeroize(derived.aesSivKey, derived.xchachaKey, derived.authVerifier, salt);
    }
  }

  private recordFailureAndMaybeLock(state: VaultState, record: AccountRecord, reasonDetail: string, nowMs: number): boolean {
    record.failedAttempts += 1;
    let lockedNow = false;
    if (record.failedAttempts >= MAX_FAILED_BEFORE_LOCK) {
      const exp = Math.min(record.failedAttempts - MAX_FAILED_BEFORE_LOCK, 7);
      const lockSec = Math.min(BASE_LOCK_SECONDS * 2 ** exp, MAX_LOCK_SECONDS);
      record.lockedUntil = new Date(nowMs + lockSec * 1000).toISOString();
      this.appendAudit(state, 'LOGIN_LOCKED', record.id, `${reasonDetail} failures=${record.failedAttempts} lock=${lockSec}s`);
      lockedNow = true;
    } else {
      this.appendAudit(state, 'LOGIN_FAILED', record.id, `${reasonDetail} failures=${record.failedAttempts}`);
    }
    record.updatedAt = new Date(nowMs).toISOString();
    return lockedNow;
  }

  private disposeUnlocked(u: UnlockedAccount | null | undefined): void {
    if (!u) return;
    zeroize(u.dek, u.edSecret, u.pqSecret);
  }

  /**
   * Unified authentication gate across ALL sensitive operations.
   * CRITICAL FIX #2: TOTP enforcement depends SOLELY on encrypted `payload.totpSecret`
   * and encrypted `payload.totpLastStepUsed` — NEVER on unprotected `record.totp.enabled`!
   */
  private async authenticateAndUnlock(
    state: VaultState,
    rawUsername: string,
    password: string,
    totpCode: string | undefined,
    nowMs: number,
    deviceProof?: DeviceProof,
    options?: { allowAuditRecovery?: boolean },
  ): Promise<UnlockedAccount> {
    const dummyKdf = KDF_PROFILES[state.defaultKdfProfile] ?? KDF_PROFILES.standard;
    let username: string;
    try {
      username = normalizeUsername(rawUsername);
    } catch {
      const dummy = await derivePasswordKeys(
        password ?? '',
        base64UrlToBytes(state.dummySalt),
        dummyKdf,
        'dummy',
      );
      zeroize(dummy.aesSivKey, dummy.xchachaKey, dummy.authVerifier);
      throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
    }

    const record = this.getAccountByUsername(state, username);
    if (!record) {
      const dummy = await derivePasswordKeys(
        password ?? '',
        base64UrlToBytes(state.dummySalt),
        dummyKdf,
        'dummy',
      );
      zeroize(dummy.aesSivKey, dummy.xchachaKey, dummy.authVerifier);
      this.appendAudit(state, 'LOGIN_FAILED', null, 'unknown_account_attempt');
      await this.storage.write(state);
      throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
    }

    this.assertAccountIdentityValid(state, record);

    if (record.lockedUntil) {
      const lockMs = Date.parse(record.lockedUntil);
      if (lockMs > nowMs) {
        const waitSec = Math.ceil((lockMs - nowMs) / 1000);
        this.appendAudit(state, 'LOGIN_LOCKED', record.id, `remaining=${waitSec}s`);
        await this.storage.write(state);
        throw new HisnError('ACCOUNT_LOCKED', `الحساب مقفل مؤقتاً للحماية من التخمين. انتظر ${waitSec} ثانية.`);
      }
      record.lockedUntil = null;
    }

    const dek = await this.unwrapDekWithPassword(record, password ?? '');
    if (!dek) {
      this.recordFailureAndMaybeLock(state, record, 'bad_password', nowMs);
      await this.storage.write(state);
      throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
    }

    try {
      const payload = this.decryptAndVerifyPayload(state, dek, record);

      // Password-authenticated operations fail closed when audit/revocation state is tampered.
      // Only backup restoration may authenticate against the existing vault; the restored bundle
      // is independently required to pass full integrity verification before it is committed.
      if (!options?.allowAuditRecovery) {
        const integrity = this.integrityEngine.verify(
          state,
          this.verifyManifestInternal(state),
          this.verifyRootPin(state),
        );
        if (!integrity.valid) {
          throw new HisnError(
            'CRYPTO_INTEGRITY',
            `تعذر إكمال المصادقة لأن سلامة الخزنة أو سجل التدقيق غير سليمة: ${integrity.issues.join(' | ')}`,
          );
        }
      }

      // CRITICAL FIX #2: check encrypted payload.totpSecret ALONE (ignore record.totp.enabled!)
      const totpCheck = this.totpEngine.verifyIfEnabled(payload, totpCode, nowMs);
      let mfaVerified = false;
      if (totpCheck.required) {
        if (!totpCheck.valid) {
          const lockedNow = this.recordFailureAndMaybeLock(state, record, 'bad_or_replayed_totp', nowMs);
          await this.storage.write(state);
          if (lockedNow) {
            throw new HisnError('ACCOUNT_LOCKED', 'تم قفل الحساب مؤقتاً بسبب تكرار رمز التحقق الثنائي الخاطئ.');
          }
          throw new HisnError('TOTP_INVALID', 'رمز التحقق الثنائي غير صحيح أو سبق استخدامه.');
        }
        // Persist replay-protection counter SOLELY inside encrypted payload; never rely on or leak via plaintext record.totp.lastStepUsed
        payload.totpLastStepUsed = totpCheck.matchedStep;
        record.totp.enabled = true;
        record.totp.lastStepUsed = -1;
        record.encryptedPayload = this.encryptPayload(dek, payload, record.id, record.encryptedPayload.suite);
        mfaVerified = true;
      }

      let verifiedDeviceId: string | undefined;
      if (deviceProof) {
        verifiedDeviceId = this.sessionEngine.verifyDeviceProof(
          state,
          record,
          payload,
          deviceProof,
          Math.floor(nowMs / 1000),
        );
      }

      record.failedAttempts = 0;
      record.lockedUntil = null;
      record.updatedAt = new Date(nowMs).toISOString();

      const edSecret = base64UrlToBytes(payload.ed25519SecretKey);
      const pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
      return { record, dek, payload, edSecret, pqSecret, mfaVerified, verifiedDeviceId };
    } catch (err) {
      zeroize(dek);
      throw err;
    }
  }

  /**
   * Unified Authorization Gate enforced inside the core for ALL vault data operations.
   * Uses ONLY verified `mfaVerified` and proof-verified `verifiedDeviceId` — never caller claims.
   * Enforces `PENDING_OWNER_APPROVAL` by requiring a valid, single-use, owner-signed approval token.
   */
  private authorizeUnlockedOrThrow(
    state: VaultState,
    unlocked: UnlockedAccount,
    permission: string,
    context?: AuthorizationContext,
  ): void {
    const decision = this.permissionEngine.evaluate({
      accountId: unlocked.record.id,
      username: unlocked.record.username,
      role: unlocked.record.role,
      permission,
      resource: context?.resource,
      action: context?.action,
      deviceId: unlocked.verifiedDeviceId,
      mfaAuthenticated: unlocked.mfaVerified,
    });

    if (decision.status === 'ALLOW') {
      return;
    }

    if (decision.status === 'PENDING_OWNER_APPROVAL') {
      if (!context?.ownerApproval) {
        throw new HisnError('APPROVAL_REQUIRED', decision.reason);
      }
      const approval = this.permissionEngine.verifyAndConsumeOwnerApproval(
        state,
        context.ownerApproval,
        {
          requesterId: unlocked.record.id,
          permission,
          resource: context.resource,
          action: context.action,
        },
      );
      this.appendAudit(
        state,
        'OWNER_APPROVAL_USED',
        unlocked.record.id,
        `approvalId=${approval.approvalId} perm=${permission}`,
        { ed25519Secret: unlocked.edSecret, mlDsa87Secret: unlocked.pqSecret },
      );
      return;
    }

    throw new HisnError('FORBIDDEN', decision.reason);
  }

  private issueToken(
    state: VaultState,
    record: AccountRecord,
    payload: AccountPrivatePayload,
    ttlSeconds: number = DEFAULT_TOKEN_TTL_SECONDS,
    options?: { mfaVerified?: boolean; verifiedDeviceId?: string },
  ): { token: string; claims: SessionClaims } {
    return this.sessionEngine.issueToken(state, record, payload, {
      ttlSeconds,
      mfaVerified: options?.mfaVerified,
      verifiedDeviceId: options?.verifiedDeviceId,
    });
  }

  async register(input: RegisterInput): Promise<RegisterResult> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const username = normalizeUsername(input.username);

      if (this.getAccountByUsername(state, username)) {
        throw new HisnError('USER_EXISTS', 'اسم المستخدم مسجّل بالفعل في هذه الخزنة.');
      }

      if (!input.allowWeakPassword) {
        const assessment = assessPassword(input.password, this.minPasswordLength);
        if (!assessment.acceptable) {
          throw new HisnError('WEAK_PASSWORD', assessment.issues[0] ?? 'كلمة المرور ضعيفة جداً.');
        }
      }

      const isFirstAccount = Object.keys(state.accounts).length === 0 && !state.rootOwnerId;
      let role: AccountRole;
      let rootSigner: UnlockedAccount | null = null;

      if (isFirstAccount) {
        role = 'owner';
      } else {
        const hasStaleGrant = Boolean(state.manifest && Object.hasOwn(state.manifest.accountGrants, username));
        const requested = input.role ?? 'member';
        if (requested === 'member' && !input.authority && !hasStaleGrant) {
          role = 'member';
        } else {
          if (!input.authority) {
            throw new HisnError(
              'FORBIDDEN',
              hasStaleGrant
                ? 'اسم المستخدم لا يزال مرتبطاً بمنحة سابقة في المانيفست. يتطلب إعادة تسجيله مصادقة المالك الجذري (authority) لتحديث المانيفست.'
                : 'لا يمكن تعيين دور مرتفع عند التسجيل بدون مصادقة المالك الجذري (authority).',
            );
          }
          rootSigner = await this.authenticateAndUnlock(
            state,
            input.authority.username,
            input.authority.password,
            input.authority.totpCode,
            Date.now(),
          );
          if (rootSigner.record.id !== state.rootOwnerId || rootSigner.record.role !== 'owner') {
            this.disposeUnlocked(rootSigner);
            throw new HisnError('FORBIDDEN', 'فقط المالك الجذري (owner) يمكنه منح أدوار مخصّصة أو توثيق الحسابات.');
          }
          role = requested;
        }
      }

      const displayName = (input.displayName ?? username).normalize('NFC').trim().slice(0, 80) || username;
      const kdfProfile = input.kdfProfile ?? state.defaultKdfProfile;
      const cipherSuite = input.cipherSuite ?? state.defaultCipherSuite;

      const accountId = uuidV4();
      const now = new Date().toISOString();
      const dek = randomBytes(32);
      const identity = generateHybridIdentityKeys();
      const recovery = generateRecoveryKey();

      try {
        const publicKeys: AccountPublicKeys = {
          ed25519: bytesToBase64Url(identity.ed25519Public),
          mlDsa87: bytesToBase64Url(identity.mlDsa87Public),
          x25519: bytesToBase64Url(identity.x25519Public),
          mlKem1024: bytesToBase64Url(identity.mlKem1024Public),
        };

        const payload: AccountPrivatePayload = {
          accountId,
          username,
          vaultId: state.vaultId,
          publicKeys,
          displayName,
          ed25519SecretKey: bytesToBase64Url(identity.ed25519Secret),
          mlDsa87SecretKey: bytesToBase64Url(identity.mlDsa87Secret),
          x25519SecretKey: bytesToBase64Url(identity.x25519Secret),
          mlKem1024SecretKey: bytesToBase64Url(identity.mlKem1024Secret),
          totpSecret: null,
          totpLastStepUsed: -1,
          secrets: {},
          notes: '',
        };

        const passwordWrap = await this.buildPasswordWrap(dek, input.password, accountId, kdfProfile, cipherSuite);
        const recoveryWrap = this.buildRecoveryWrap(dek, recovery.rawBytes, accountId, cipherSuite);
        const encryptedPayload = this.encryptPayload(dek, payload, accountId, cipherSuite);

        const selfCert =
          role === 'member'
            ? this.createSelfCertificate(
                state.vaultId,
                accountId,
                username,
                publicKeys,
                identity.ed25519Secret,
                identity.mlDsa87Secret,
              )
            : undefined;

        const record: AccountRecord = {
          id: accountId,
          username,
          displayName,
          role,
          createdAt: now,
          updatedAt: now,
          publicKeys,
          ...(selfCert ? { selfCert } : {}),
          passwordWrap,
          recoveryWrap,
          encryptedPayload,
          failedAttempts: 0,
          lockedUntil: null,
          totp: { enabled: false, lastStepUsed: -1 },
          tokenVersion: 1,
        };

        state.accounts[username] = record;

        let rootFp: string | null = null;
        if (isFirstAccount) {
          state.rootOwnerId = accountId;
          state.rootOwnerPublicKeys = { ...publicKeys };
          state.manifest = this.signManifest(state, {
            id: accountId,
            edSecret: identity.ed25519Secret,
            pqSecret: identity.mlDsa87Secret,
          }, [username]);
          rootFp = rootOwnerFingerprint(publicKeys.ed25519, publicKeys.mlDsa87);
        } else if (rootSigner) {
          state.manifest = this.signManifest(state, {
            id: rootSigner.record.id,
            edSecret: rootSigner.edSecret,
            pqSecret: rootSigner.pqSecret,
          }, [username]);
          rootFp = state.rootOwnerPublicKeys
            ? rootOwnerFingerprint(state.rootOwnerPublicKeys.ed25519, state.rootOwnerPublicKeys.mlDsa87)
            : null;
        }

        this.appendAudit(
          state,
          'ACCOUNT_REGISTER',
          accountId,
          `username=${username} role=${role} kdf=${kdfProfile} suite=${cipherSuite}`,
          { ed25519Secret: identity.ed25519Secret, mlDsa87Secret: identity.mlDsa87Secret },
        );
        await this.storage.write(state);

        const { token } = this.issueToken(state, record, payload, input.ttlSeconds);
        return {
          account: toSummary(record),
          recoveryKey: recovery.formatted,
          sessionToken: token,
          rootFingerprint: rootFp,
          manifestVersion: state.manifest?.version ?? null,
        };
      } finally {
        this.disposeUnlocked(rootSigner);
        zeroize(
          dek,
          recovery.rawBytes,
          identity.ed25519Secret,
          identity.mlDsa87Secret,
          identity.x25519Secret,
          identity.mlKem1024Secret,
        );
      }
    });
  }

  /**
   * Lets the root owner cryptographically endorse an unendorsed member's public keys & role
   * into the monotonic root-signed manifest.
   */
  async endorseAccount(
    ownerAuth: AuthorityCredentials,
    targetUsername: string,
  ): Promise<{ manifestVersion: number }> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const owner = await this.authenticateAndUnlock(
        state,
        ownerAuth.username,
        ownerAuth.password,
        ownerAuth.totpCode,
        Date.now(),
      );
      try {
        if (owner.record.id !== state.rootOwnerId || owner.record.role !== 'owner') {
          throw new HisnError('FORBIDDEN', 'فقط المالك الجذري يمكنه توثيق الحسابات في المانيفست.');
        }
        const normTarget = normalizeUsername(targetUsername);
        const record = this.getAccountByUsername(state, normTarget);
        if (!record) throw new HisnError('NOT_FOUND', 'الحساب المطلوب غير موجود.');
        this.assertAccountIdentityValid(state, record);
        state.manifest = this.signManifest(
          state,
          { id: owner.record.id, edSecret: owner.edSecret, pqSecret: owner.pqSecret },
          [normTarget],
        );
        this.appendAudit(state, 'ROLE_CHANGED', owner.record.id, `endorsed=${normTarget} v=${state.manifest.version}`, {
          ed25519Secret: owner.edSecret,
          mlDsa87Secret: owner.pqSecret,
        });
        await this.storage.write(state);
        return { manifestVersion: state.manifest.version };
      } finally {
        this.disposeUnlocked(owner);
      }
    });
  }

  async login(input: LoginInput): Promise<LoginResult> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const nowMs = Date.now();
      pruneRevokedTokens(state.revokedTokenIds, Math.floor(nowMs / 1000));

      const unlocked = await this.authenticateAndUnlock(
        state,
        input.username,
        input.password,
        input.totpCode,
        nowMs,
        input.deviceProof,
      );

      try {
        this.appendAudit(
          state,
          'LOGIN_SUCCESS',
          unlocked.record.id,
          `username=${unlocked.record.username} mfa=${unlocked.mfaVerified ? 1 : 0}${unlocked.verifiedDeviceId ? ` device=${unlocked.verifiedDeviceId}` : ''}`,
          {
            ed25519Secret: unlocked.edSecret,
            mlDsa87Secret: unlocked.pqSecret,
          },
        );
        await this.storage.write(state);

        const { token, claims } = this.issueToken(state, unlocked.record, unlocked.payload, input.ttlSeconds, {
          mfaVerified: unlocked.mfaVerified,
          verifiedDeviceId: unlocked.verifiedDeviceId,
        });
        return {
          account: toSummary(unlocked.record),
          sessionToken: token,
          claims,
        };
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  /**
   * Issues a short-lived one-time challenge before device proof-of-possession login.
   * A challenge is bound to the current vault, account, and requested device identifier.
   */
  async createDeviceChallenge(username: string, deviceId: string): Promise<DeviceChallenge> {
    const safeUsername = normalizeUsername(username);
    const safeDeviceId = normalizeDeviceId(deviceId);
    const state = await this.storage.read();
    if (!state) {
      throw new HisnError('AUTH_FAILED', 'تعذر إصدار تحدي الجهاز.');
    }
    const record = this.getAccountByUsername(state, safeUsername);
    if (!record) {
      throw new HisnError('AUTH_FAILED', 'تعذر إصدار تحدي الجهاز.');
    }
    this.assertAccountIdentityValid(state, record);
    return this.sessionEngine.createDeviceChallenge(state, record, safeDeviceId);
  }

  /**
   * Enrolls a trusted device Ed25519 public key inside the account's encrypted payload.
   * Subsequent logins must answer a fresh server-issued challenge to bind `claims.deviceId`.
   */
  async registerDevice(
    username: string,
    password: string,
    deviceId: string,
    deviceEd25519PublicBase64Url: string,
    totpCode?: string,
  ): Promise<{ deviceId: string }> {
    const safeDeviceId = normalizeDeviceId(deviceId);
    if (
      typeof deviceEd25519PublicBase64Url !== 'string' ||
      deviceEd25519PublicBase64Url.length !== 43 ||
      !/^[A-Za-z0-9_-]{43}$/.test(deviceEd25519PublicBase64Url)
    ) {
      throw new HisnError('INVALID_INPUT', 'ترميز مفتاح الجهاز العام Ed25519 غير صالح.');
    }
    const pubBytes = base64UrlToBytes(deviceEd25519PublicBase64Url);
    if (pubBytes.length !== CRYPTO_KEY_LENGTHS.ed25519Public) {
      throw new HisnError('INVALID_INPUT', 'طول مفتاح الجهاز العام (Ed25519) غير صالح.');
    }
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
      try {
        if (!unlocked.payload.trustedDevices) unlocked.payload.trustedDevices = {};
        const previousPublicKey = unlocked.payload.trustedDevices[safeDeviceId];
        if (previousPublicKey !== deviceEd25519PublicBase64Url) {
          unlocked.payload.trustedDevices[safeDeviceId] = deviceEd25519PublicBase64Url;
          unlocked.record.tokenVersion += 1;
        }
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        this.appendAudit(state, 'DEVICE_REGISTERED', unlocked.record.id, `device=${safeDeviceId} tokenVersion=${unlocked.record.tokenVersion}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
        return { deviceId: safeDeviceId };
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async revokeDevice(
    username: string,
    password: string,
    deviceId: string,
    totpCode?: string,
  ): Promise<void> {
    const safeDeviceId = normalizeDeviceId(deviceId);
    await this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
      try {
        if (unlocked.payload.trustedDevices && Object.hasOwn(unlocked.payload.trustedDevices, safeDeviceId)) {
          delete unlocked.payload.trustedDevices[safeDeviceId];
          unlocked.record.tokenVersion += 1;
        }
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        this.appendAudit(state, 'DEVICE_REVOKED', unlocked.record.id, `device=${safeDeviceId} tokenVersion=${unlocked.record.tokenVersion}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  /**
   * Issues a hybrid-signed, single-use OwnerApprovalToken strictly bound to a requester, permission,
   * resource, action, and short expiry window (max 15 min).
   */
  async issueOwnerApproval(
    ownerAuth: AuthorityCredentials,
    request: {
      requesterUsername: string;
      permission: string;
      resource?: string;
      action?: string;
      ttlSeconds?: number;
    },
  ): Promise<OwnerApprovalToken> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const owner = await this.authenticateAndUnlock(
        state,
        ownerAuth.username,
        ownerAuth.password,
        ownerAuth.totpCode,
        Date.now(),
      );
      try {
        if (owner.record.id !== state.rootOwnerId || owner.record.role !== 'owner') {
          throw new HisnError('FORBIDDEN', 'فقط المالك الجذري للخزنة يمكنه إصدار موافقات العمليات.');
        }
        const target = this.getAccountByUsername(state, normalizeUsername(request.requesterUsername));
        if (!target) {
          throw new HisnError('NOT_FOUND', 'الحساب طالب الموافقة غير موجود.');
        }
        const approval = this.permissionEngine.issueOwnerApproval(
          state,
          owner.record.id,
          { ed25519Secret: owner.edSecret, mlDsa87Secret: owner.pqSecret },
          {
            requesterId: target.id,
            permission: request.permission,
            resource: request.resource,
            action: request.action,
            ttlSeconds: request.ttlSeconds,
          },
        );
        this.appendAudit(
          state,
          'OWNER_APPROVAL_ISSUED',
          owner.record.id,
          `approvalId=${approval.approvalId} target=${target.id} perm=${request.permission}`,
          { ed25519Secret: owner.edSecret, mlDsa87Secret: owner.pqSecret },
        );
        await this.storage.write(state);
        return approval;
      } finally {
        this.disposeUnlocked(owner);
      }
    });
  }

  async verifyToken(
    token: string,
    requiredPermission?: Permission | string,
    context?: AuthorizationContext,
  ): Promise<VerifiedSession> {
    const state = await this.storage.read();
    if (!state) {
      throw new HisnError('TOKEN_INVALID', 'الخزنة غير مهيّأة.');
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const { bodyB64, edSigB64, pqSigB64, claims } = this.sessionEngine.parseAndValidate(token, state.vaultId, nowSec);

    if (Object.hasOwn(state.revokedTokenIds, claims.jti)) {
      throw new HisnError('TOKEN_INVALID', 'تم إلغاء رمز الجلسة هذا.');
    }

    const record = this.getAccountById(state, claims.sub);
    if (!record || record.username !== claims.username) {
      throw new HisnError('TOKEN_INVALID', 'الحساب المرتبط برمز الجلسة غير موجود أو غير متطابق.');
    }
    const versionEvent = [...state.auditLog].reverse().find((entry) => {
      const isOwnInvalidation =
        entry.actorId === record.id &&
        (entry.type === 'PASSWORD_CHANGED' ||
          entry.type === 'ACCOUNT_RECOVERED' ||
          entry.type === 'DEVICE_REGISTERED' ||
          entry.type === 'DEVICE_REVOKED' ||
          entry.type === 'TOTP_ENABLED' ||
          entry.type === 'TOTP_DISABLED');
      const isTargetRoleChange =
        entry.type === 'ROLE_CHANGED' &&
        entry.detail.split(/\s+/).includes(`targetId=${record.id}`);
      return (isOwnInvalidation || isTargetRoleChange) && /(?:^|\s)tokenVersion=/.test(entry.detail);
    });
    if (versionEvent) {
      const versionMatch = /(?:^|\s)tokenVersion=(\d+)(?:\s|$)/.exec(versionEvent.detail);
      if (!versionMatch || Number(versionMatch[1]) !== record.tokenVersion) {
        throw new HisnError('CRYPTO_INTEGRITY', 'إصدار الجلسات المخزّن لا يطابق آخر إصدار موثّق في سجل التدقيق.');
      }
    }
    if (claims.tokenVersion !== record.tokenVersion) {
      throw new HisnError('TOKEN_INVALID', 'تم إبطال الجلسة بعد تغيير كلمة المرور أو الصلاحيات.');
    }

    // Verifies manifest signature, minManifestVersion, root pin, AND account grant / selfCert!
    this.assertAccountIdentityValid(state, record);

    if (!this.sessionEngine.verifyHybridSignatures(bodyB64, edSigB64, pqSigB64, record)) {
      throw new HisnError('TOKEN_INVALID', 'فشل التحقق من التوقيع الرقمي الهجين (Ed25519 + ML-DSA-87).');
    }

    const integrity = this.integrityEngine.verify(
      state,
      this.verifyManifestInternal(state),
      this.verifyRootPin(state),
    );
    if (!integrity.valid) {
      throw new HisnError(
        'CRYPTO_INTEGRITY',
        `تعذر قبول الجلسة لأن سلامة الخزنة لم تجتز التحقق: ${integrity.issues.join(' | ')}`,
      );
    }
    const currentPermissions = ROLE_PERMISSIONS[record.role];
    // P0 FIX: Always route requiredPermission through PolicyEngine (ABAC + MFA + device + deny overrides + owner approval)
    if (requiredPermission) {
      const decision = this.permissionEngine.evaluate({
        accountId: record.id,
        username: record.username,
        role: record.role,
        permission: requiredPermission,
        resource: context?.resource,
        action: context?.action,
        deviceId: claims.deviceId,
        mfaAuthenticated: claims.mfa === true,
      });
      if (decision.status === 'PENDING_OWNER_APPROVAL') {
        throw new HisnError(
          'APPROVAL_REQUIRED',
          `${decision.reason} لا يمكن استهلاك الموافقة عبر verifyToken لأنه لا يملك مفاتيح الحساب الخاصة لتوقيع حدث الاستهلاك؛ مرّر الموافقة إلى عملية الخزنة نفسها.`,
        );
      }
      if (decision.status !== 'ALLOW') {
        throw new HisnError('FORBIDDEN', decision.reason);
      }
    }

    return {
      valid: true,
      claims: { ...claims, mfa: claims.mfa === true, role: record.role, permissions: [...currentPermissions] },
      account: toSummary(record),
      signaturesVerified: { ed25519: true, mlDsa87: true },
      manifestVerified: true,
      manifestVersion: state.manifest?.version ?? null,
    };
  }

  /**
   * P0 FIX: Extracts `mfaAuthenticated` and `deviceId` EXCLUSIVELY from verified, hybrid-signed
   * `SessionClaims`. Callers can no longer spoof MFA or device identity via arguments!
   */
  async checkPermission(
    token: string,
    permission: string,
    context?: { resource?: string; action?: string },
  ): Promise<AccessDecision> {
    const verified = await this.verifyToken(token);
    return this.permissionEngine.evaluate({
      accountId: verified.account.id,
      username: verified.account.username,
      role: verified.account.role,
      permission,
      resource: context?.resource,
      action: context?.action,
      deviceId: verified.claims.deviceId,
      mfaAuthenticated: verified.claims.mfa === true,
    });
  }

  addPolicy(policy: AbacPolicy): void {
    this.policy.addPolicy(policy);
  }

  removePolicy(policyId: string): boolean {
    return this.policy.removePolicy(policyId);
  }

  /**
   * P0/P1 FIX:
   * - Verifies token format, strict claims schema, account identity, and BOTH hybrid signatures BEFORE revoking.
   * - Requires verified `signerAuth` (token owner or root owner) so `TOKEN_REVOKED` is ALWAYS hybrid-signed
   *   and `auditCheckpoint` is immediately updated!
   * - Fails closed via `pruneRevokedTokens(..., { reserveSlot: true })` so unexpired revocations are NEVER evicted.
   */
  async revokeToken(token: string, signerAuth: AuthorityCredentials): Promise<void> {
    if (!signerAuth) {
      throw new HisnError('AUTH_FAILED', 'يتطلب إبطال الرمز مصادقة صاحب الجلسة أو المالك الجذري لتوقيع حدث TOKEN_REVOKED وتحديث نقطة التثبيت.');
    }
    await this.storage.withLock(async () => {
      const state = await this.storage.read();
      if (!state) {
        throw new HisnError('TOKEN_INVALID', 'الخزنة غير مهيّأة.');
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const { bodyB64, edSigB64, pqSigB64, claims } = this.sessionEngine.parseAndValidate(
        token,
        state.vaultId,
        nowSec,
        { allowExpired: false },
      );

      const record = this.getAccountById(state, claims.sub);
      if (!record || record.username !== claims.username) {
        throw new HisnError('TOKEN_INVALID', 'الحساب المرتبط برمز الجلسة غير موجود أو غير متطابق.');
      }
      this.assertAccountIdentityValid(state, record);

      if (!this.sessionEngine.verifyHybridSignatures(bodyB64, edSigB64, pqSigB64, record)) {
        throw new HisnError('TOKEN_INVALID', 'لا يمكن إلغاء رمز جلسة بتوقيع هجين غير صالح.');
      }

      const signer = await this.authenticateAndUnlock(
        state,
        signerAuth.username,
        signerAuth.password,
        signerAuth.totpCode,
        Date.now(),
      );
      try {
        const isSelf = signer.record.id === record.id;
        const isRootOwner = signer.record.id === state.rootOwnerId && signer.record.role === 'owner';
        if (!isSelf && !isRootOwner) {
          throw new HisnError('FORBIDDEN', 'فقط صاحب الجلسة أو المالك الجذري يمكنه إبطال هذا الرمز.');
        }

        pruneRevokedTokens(state.revokedTokenIds, nowSec, { reserveSlot: true });
        state.revokedTokenIds[claims.jti] = claims.exp;
        this.appendAudit(
          state,
          'TOKEN_REVOKED',
          signer.record.id,
          `jti=${claims.jti} exp=${claims.exp} sub=${record.id}`,
          { ed25519Secret: signer.edSecret, mlDsa87Secret: signer.pqSecret },
        );
        await this.storage.write(state);
      } finally {
        this.disposeUnlocked(signer);
      }
    });
  }

  async listAccounts(): Promise<AccountSummary[]> {
    const state = await this.storage.read();
    if (!state) return [];
    return Object.values(state.accounts)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .map(toSummary);
  }

  async getVaultSummary() {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const pin = this.verifyRootPin(state);
      return {
        vaultId: state.vaultId,
        schema: state.schema,
        createdAt: state.createdAt,
        updatedAt: state.updatedAt,
        defaultKdfProfile: state.defaultKdfProfile,
        defaultCipherSuite: state.defaultCipherSuite,
        rootFingerprint: pin.rootFp,
        manifestVersion: state.manifest?.version ?? null,
        accountCount: Object.keys(state.accounts).length,
        auditCount: state.auditLog.length,
        revokedTokenCount: Object.keys(state.revokedTokenIds).length,
      };
    });
  }

  /**
   * Secret-free diagnostics summary (replaces unsafe direct state inspection in UI/host apps).
   */
  async getDiagnostics() {
    const summary = await this.getVaultSummary();
    const integrity = await this.verifyVaultIntegrity();
    return {
      ...summary,
      integrity,
      policyCount: this.policy.listPolicies().length,
    };
  }

  /**
   * Produces a secret-free Security Health Report suitable for UI dashboards or export.
   */
  async getSecurityHealthReport(externalCheckpoint?: SignedAuditCheckpoint): Promise<SecurityHealthReport> {
    const state = await this.storage.read();
    const integrity = await this.verifyVaultIntegrity(externalCheckpoint);
    return buildSecurityHealthReport(state, integrity);
  }

  /**
   * Runs a non-destructive tamper-detection simulation on an isolated in-memory copy of the audit log.
   */
  async simulateAuditTamper(): Promise<AuditVerificationResult> {
    const state = await this.storage.read();
    if (!state || state.auditLog.length === 0) {
      return verifyAuditLogState(state);
    }
    const clone = JSON.parse(JSON.stringify(state)) as VaultState;
    clone.auditLog[0].detail = 'SIMULATED_ATTACKER_EDIT';
    return verifyAuditLogState(clone);
  }

  async exportAuditReport(externalCheckpoint?: SignedAuditCheckpoint): Promise<AuditExportReport | null> {
    const state = await this.storage.read();
    if (!state) return null;
    return buildAuditExportReport(state, externalCheckpoint);
  }

  /**
   * @deprecated Prefer `getDiagnostics()`, `getSecurityHealthReport()`, or `simulateAuditTamper()`
   * so sensitive key-wrap metadata is never exposed to UI components.
   */
  async getStateSnapshot(): Promise<VaultState> {
    return this.storage.withLock(async () => this.ensureStateUnlocked());
  }

  async getAuditLog(): Promise<AuditEntry[]> {
    const state = await this.storage.read();
    return state ? [...state.auditLog] : [];
  }

  async getAuditCheckpoint(): Promise<SignedAuditCheckpoint | null> {
    const state = await this.storage.read();
    return state?.auditCheckpoint ? { ...state.auditCheckpoint } : null;
  }

  async verifyVaultIntegrity(externalCheckpoint?: SignedAuditCheckpoint): Promise<VaultIntegrityResult> {
    let state: VaultState | null;
    try {
      state = await this.storage.read();
    } catch (err) {
      if (err instanceof HisnError && (err.code === 'CRYPTO_INTEGRITY' || err.code === 'CAPACITY_EXCEEDED')) {
        return {
          valid: false,
          rootFingerprint: null,
          manifestVersion: null,
          pinnedMatch: null,
          manifestValid: false,
          auditValid: false,
          issues: [err.message],
        };
      }
      throw err;
    }
    if (!state) {
      return this.integrityEngine.verify(null, { valid: false, reason: null }, { rootFp: null, pinnedMatch: null });
    }
    const pin = this.verifyRootPin(state);
    const manifest = this.verifyManifestInternal(state);
    return this.integrityEngine.verify(state, manifest, pin, externalCheckpoint);
  }

  async setSecret(
    username: string,
    password: string,
    key: string,
    value: string,
    totpCode?: string,
    options?: AuthorizationContext & { deviceProof?: DeviceProof },
  ): Promise<void> {
    const safeKey = assertSafeKey(key, 'اسم المفتاح');
    if (safeKey.length > MAX_SECRET_KEY_LEN || typeof value !== 'string' || value.length > MAX_SECRET_VAL_LEN) {
      throw new HisnError('INVALID_INPUT', 'حجم المفتاح أو القيمة يتجاوز الحد المسموح.');
    }
    await this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(
        state,
        username,
        password,
        totpCode,
        Date.now(),
        options?.deviceProof,
      );
      try {
        this.authorizeUnlockedOrThrow(state, unlocked, 'vault:write', {
          resource: `secret:${safeKey}`,
          action: 'write',
          ownerApproval: options?.ownerApproval,
        });
        unlocked.payload.secrets[safeKey] = value;
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        this.appendAudit(state, 'SECRET_UPDATED', unlocked.record.id, `key=${safeKey}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async deleteSecret(
    username: string,
    password: string,
    key: string,
    totpCode?: string,
    options?: AuthorizationContext & { deviceProof?: DeviceProof },
  ): Promise<void> {
    const safeKey = assertSafeKey(key, 'اسم المفتاح');
    await this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(
        state,
        username,
        password,
        totpCode,
        Date.now(),
        options?.deviceProof,
      );
      try {
        this.authorizeUnlockedOrThrow(state, unlocked, 'vault:write', {
          resource: `secret:${safeKey}`,
          action: 'delete',
          ownerApproval: options?.ownerApproval,
        });
        if (Object.hasOwn(unlocked.payload.secrets, safeKey)) {
          delete unlocked.payload.secrets[safeKey];
        }
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        this.appendAudit(state, 'SECRET_DELETED', unlocked.record.id, `key=${safeKey}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async getSecret(
    username: string,
    password: string,
    key: string,
    totpCode?: string,
    options?: AuthorizationContext & { deviceProof?: DeviceProof },
  ): Promise<string | null> {
    const safeKey = assertSafeKey(key, 'اسم المفتاح');
    if (safeKey.length > MAX_SECRET_KEY_LEN) {
      throw new HisnError('INVALID_INPUT', 'اسم المفتاح يتجاوز الحد الأقصى المسموح.');
    }
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(
        state,
        username,
        password,
        totpCode,
        Date.now(),
        options?.deviceProof,
      );
      try {
        this.authorizeUnlockedOrThrow(state, unlocked, 'vault:read', {
          resource: `secret:${safeKey}`,
          action: 'read',
          ownerApproval: options?.ownerApproval,
        });
        await this.storage.write(state);
        return Object.hasOwn(unlocked.payload.secrets, safeKey)
          ? unlocked.payload.secrets[safeKey]
          : null;
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async getSecrets(
    username: string,
    password: string,
    totpCode?: string,
    options?: AuthorizationContext & { deviceProof?: DeviceProof },
  ): Promise<Record<string, string>> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(
        state,
        username,
        password,
        totpCode,
        Date.now(),
        options?.deviceProof,
      );
      try {
        this.authorizeUnlockedOrThrow(state, unlocked, 'vault:read', {
          resource: 'vault:secrets',
          action: 'read',
          ownerApproval: options?.ownerApproval,
        });
        await this.storage.write(state);
        return { ...unlocked.payload.secrets };
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async sealForAccount(recipientUsername: string, plaintextMessage: string): Promise<SealedMessageBundle> {
    if (typeof plaintextMessage !== 'string' || plaintextMessage.length > MAX_SEALED_MESSAGE_BYTES) {
      throw new HisnError('CAPACITY_EXCEEDED', 'حجم الرسالة المختومة يتجاوز الحد الأقصى 1 MiB.');
    }
    const sizeProbe = utf8ToBytes(plaintextMessage);
    const messageBytes = sizeProbe.length;
    zeroize(sizeProbe);
    if (messageBytes > MAX_SEALED_MESSAGE_BYTES) {
      throw new HisnError('CAPACITY_EXCEEDED', 'حجم الرسالة بعد ترميز UTF-8 يتجاوز الحد الأقصى 1 MiB.');
    }
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const normRecipient = normalizeUsername(recipientUsername);
      const recipient = this.getAccountByUsername(state, normRecipient);
      if (!recipient) {
        throw new HisnError('NOT_FOUND', 'الحساب المستقبِل غير موجود.');
      }
      // CRITICAL FIX #3: verify recipient's encryption public keys (manifest OR selfCert) BEFORE sealing!
      this.assertAccountIdentityValid(state, recipient);

      const bundle = this.vaultEngine.sealForRecipient(recipient, plaintextMessage);
      this.appendAudit(state, 'PQ_MESSAGE_SEALED', recipient.id, `recipient=${recipient.username}`);
      await this.storage.write(state);
      return bundle;
    });
  }

  async unsealMessage(
    username: string,
    password: string,
    bundle: SealedMessageBundle,
    totpCode?: string,
    options?: AuthorizationContext & { deviceProof?: DeviceProof },
  ): Promise<string> {
    if (
      !bundle ||
      bundle.schema !== 'hisn-pq-sealed/v1' ||
      typeof bundle.recipientId !== 'string' ||
      !UUID_V4_PATTERN.test(bundle.recipientId) ||
      typeof bundle.ephemeralX25519Public !== 'string' ||
      bundle.ephemeralX25519Public.length !== 43 ||
      !BASE64URL_PATTERN.test(bundle.ephemeralX25519Public) ||
      typeof bundle.mlKem1024Ciphertext !== 'string' ||
      bundle.mlKem1024Ciphertext.length !== Math.ceil(CRYPTO_KEY_LENGTHS.mlKem1024Ciphertext * 4 / 3) ||
      !BASE64URL_PATTERN.test(bundle.mlKem1024Ciphertext) ||
      !bundle.envelope ||
      typeof bundle.envelope.ct !== 'string' ||
      bundle.envelope.ct.length > MAX_SEALED_CIPHERTEXT_BASE64_CHARS
    ) {
      throw new HisnError('CRYPTO_INTEGRITY', 'صيغة الرسالة المختومة أو أحجام مكوناتها غير صالحة.');
    }
    validateCipherEnvelopeShape(bundle.envelope, 'غلاف الرسالة المختومة');
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(
        state,
        username,
        password,
        totpCode,
        Date.now(),
        options?.deviceProof,
      );
      try {
        this.authorizeUnlockedOrThrow(state, unlocked, 'vault:read', {
          resource: `sealed-message:${bundle.recipientId}`,
          action: 'unseal',
          ownerApproval: options?.ownerApproval,
        });
        const text = this.vaultEngine.unsealForAccount(unlocked.record, unlocked.payload, bundle);
        this.appendAudit(state, 'PQ_MESSAGE_UNSEALED', unlocked.record.id, `recipient=${unlocked.record.username}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
        return text;
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async enableTotp(
    username: string,
    password: string,
    currentTotpCode?: string,
  ): Promise<{ secret: string; otpAuthUri: string }> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, password, currentTotpCode, Date.now());
      try {
        const secret = generateTotpSecret();
        unlocked.payload.totpSecret = secret;
        unlocked.payload.totpLastStepUsed = -1;
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        unlocked.record.totp = { enabled: true, lastStepUsed: -1 };
        unlocked.record.tokenVersion += 1;
        this.appendAudit(state, 'TOTP_ENABLED', unlocked.record.id, `username=${unlocked.record.username} tokenVersion=${unlocked.record.tokenVersion}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
        return { secret, otpAuthUri: buildOtpAuthUri(secret, unlocked.record.username) };
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async disableTotp(username: string, password: string, totpCode: string): Promise<void> {
    await this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
      try {
        unlocked.payload.totpSecret = null;
        unlocked.payload.totpLastStepUsed = -1;
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        unlocked.record.totp = { enabled: false, lastStepUsed: -1 };
        unlocked.record.tokenVersion += 1;
        this.appendAudit(state, 'TOTP_DISABLED', unlocked.record.id, `username=${unlocked.record.username} tokenVersion=${unlocked.record.tokenVersion}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async changePassword(
    username: string,
    oldPassword: string,
    newPassword: string,
    totpCode?: string,
    allowWeak = false,
  ): Promise<void> {
    if (!allowWeak) {
      const check = assessPassword(newPassword, this.minPasswordLength);
      if (!check.acceptable) {
        throw new HisnError('WEAK_PASSWORD', check.issues[0] ?? 'كلمة المرور الجديدة ضعيفة.');
      }
    }
    await this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, oldPassword, totpCode, Date.now());
      try {
        unlocked.record.passwordWrap = await this.buildPasswordWrap(
          unlocked.dek,
          newPassword,
          unlocked.record.id,
          unlocked.record.passwordWrap.kdf.profile,
          unlocked.record.encryptedPayload.suite,
        );
        unlocked.record.tokenVersion += 1;
        this.appendAudit(state, 'PASSWORD_CHANGED', unlocked.record.id, `username=${unlocked.record.username} tokenVersion=${unlocked.record.tokenVersion}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async recoverAccount(
    username: string,
    recoveryKeyFormatted: string,
    newPassword: string,
    allowWeak = false,
  ): Promise<{ newRecoveryKey: string }> {
    if (!allowWeak) {
      const check = assessPassword(newPassword, this.minPasswordLength);
      if (!check.acceptable) {
        throw new HisnError('WEAK_PASSWORD', check.issues[0] ?? 'كلمة المرور الجديدة ضعيفة.');
      }
    }
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const normUser = normalizeUsername(username);
      const record = this.getAccountByUsername(state, normUser);
      if (!record) {
        throw new HisnError('RECOVERY_FAILED', 'فشل استرداد الحساب. تحقق من اسم المستخدم ومفتاح الاسترداد.');
      }

      const nowMs = Date.now();
      if (record.lockedUntil && Date.parse(record.lockedUntil) > nowMs) {
        const waitSec = Math.ceil((Date.parse(record.lockedUntil) - nowMs) / 1000);
        throw new HisnError('ACCOUNT_LOCKED', `الحساب مقفل مؤقتاً. انتظر ${waitSec} ثانية.`);
      }

      const rawRecovery = parseRecoveryKey(recoveryKeyFormatted);
      const salt = base64UrlToBytes(record.recoveryWrap.salt);
      const derived = expandDomainKeys(rawRecovery, salt, `recovery:${record.id}`);
      let dek: Uint8Array | null = null;
      let edSecret: Uint8Array | null = null;
      let pqSecret: Uint8Array | null = null;
      const nextRecovery = generateRecoveryKey();

      try {
        const expected = base64UrlToBytes(record.recoveryWrap.verifier);
        if (!constantTimeEqual(derived.authVerifier, expected)) {
          this.recordFailureAndMaybeLock(state, record, 'bad_recovery_key', nowMs);
          await this.storage.write(state);
          throw new HisnError('RECOVERY_FAILED', 'مفتاح الاسترداد غير صحيح لهذا الحساب.');
        }
        dek = decryptEnvelope(record.recoveryWrap.wrappedDek, derived, dekWrapAad(record.id, 'recovery'));
        const payload = this.decryptAndVerifyPayload(state, dek, record);
        edSecret = base64UrlToBytes(payload.ed25519SecretKey);
        pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);

        record.passwordWrap = await this.buildPasswordWrap(
          dek,
          newPassword,
          record.id,
          record.passwordWrap.kdf.profile,
          record.encryptedPayload.suite,
        );
        record.recoveryWrap = this.buildRecoveryWrap(
          dek,
          nextRecovery.rawBytes,
          record.id,
          record.encryptedPayload.suite,
        );
        record.tokenVersion += 1;
        record.failedAttempts = 0;
        record.lockedUntil = null;
        record.updatedAt = new Date(nowMs).toISOString();
        this.appendAudit(state, 'ACCOUNT_RECOVERED', record.id, `username=${record.username} tokenVersion=${record.tokenVersion}`, {
          ed25519Secret: edSecret,
          mlDsa87Secret: pqSecret,
        });
        await this.storage.write(state);
        return { newRecoveryKey: nextRecovery.formatted };
      } finally {
        zeroize(
          rawRecovery,
          salt,
          derived.aesSivKey,
          derived.xchachaKey,
          derived.authVerifier,
          dek,
          edSecret,
          pqSecret,
          nextRecovery.rawBytes,
        );
      }
    });
  }

  async setRole(
    ownerAuth: AuthorityCredentials,
    targetUsername: string,
    newRole: AccountRole,
  ): Promise<{ account: AccountSummary; manifestVersion: number }> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const owner = await this.authenticateAndUnlock(
        state,
        ownerAuth.username,
        ownerAuth.password,
        ownerAuth.totpCode,
        Date.now(),
      );
      try {
        if (owner.record.id !== state.rootOwnerId || owner.record.role !== 'owner') {
          throw new HisnError('FORBIDDEN', 'تعديل الأدوار وإعادة توقيع المانيفست يتطلب المالك الجذري (owner).');
        }
        const normTarget = normalizeUsername(targetUsername);
        const record = this.getAccountByUsername(state, normTarget);
        if (!record) {
          throw new HisnError('NOT_FOUND', 'الحساب المطلوب غير موجود.');
        }
        if (record.id === state.rootOwnerId && newRole !== 'owner') {
          throw new HisnError('FORBIDDEN', 'لا يمكن تخفيض دور المالك الجذري للخزنة.');
        }
        record.role = newRole;
        record.tokenVersion += 1;
        record.updatedAt = new Date().toISOString();

        // Increment monotonic manifest version & record target in accountGrants (even for member/viewer!)
        state.manifest = this.signManifest(
          state,
          { id: owner.record.id, edSecret: owner.edSecret, pqSecret: owner.pqSecret },
          [normTarget],
        );

        this.appendAudit(
          state,
          'ROLE_CHANGED',
          owner.record.id,
          `target=${normTarget} targetId=${record.id} role=${newRole} v=${state.manifest.version} tokenVersion=${record.tokenVersion}`,
          { ed25519Secret: owner.edSecret, mlDsa87Secret: owner.pqSecret },
        );
        await this.storage.write(state);
        return { account: toSummary(record), manifestVersion: state.manifest.version };
      } finally {
        this.disposeUnlocked(owner);
      }
    });
  }

  async deleteAccount(
    username: string,
    password: string,
    totpCode?: string,
    ownerAuth?: AuthorityCredentials,
  ): Promise<{ manifestVersion: number | null }> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
      let rootSigner: UnlockedAccount | null = null;
      try {
        if (unlocked.record.id === state.rootOwnerId) {
          throw new HisnError('FORBIDDEN', 'لا يمكن حذف حساب المالك الجذري للخزنة.');
        }
        const targetUsername = unlocked.record.username;
        const hasManifestGrant = Boolean(state.manifest && Object.hasOwn(state.manifest.accountGrants, targetUsername));

        if (hasManifestGrant) {
          if (!ownerAuth) {
            throw new HisnError(
              'FORBIDDEN',
              'حذف حساب موثّق في المانيفست يتطلب مصادقة المالك الجذري (ownerAuth) لإزالة منحته وإعادة توقيع المانيفست.',
            );
          }
          rootSigner = await this.authenticateAndUnlock(
            state,
            ownerAuth.username,
            ownerAuth.password,
            ownerAuth.totpCode,
            Date.now(),
          );
          if (rootSigner.record.id !== state.rootOwnerId || rootSigner.record.role !== 'owner') {
            throw new HisnError('FORBIDDEN', 'فقط المالك الجذري يمكنه إزالة منحة الحساب المحذوف من المانيفست.');
          }
        }

        const id = unlocked.record.id;
        state.archivedPublicKeys[id] = {
          ed25519: unlocked.record.publicKeys.ed25519,
          mlDsa87: unlocked.record.publicKeys.mlDsa87,
        };
        delete state.accounts[targetUsername];

        if (rootSigner) {
          // signManifest retains grants only for accounts still present in state.accounts and increments version
          state.manifest = this.signManifest(state, {
            id: rootSigner.record.id,
            edSecret: rootSigner.edSecret,
            pqSecret: rootSigner.pqSecret,
          });
        }

        this.appendAudit(
          state,
          'ACCOUNT_DELETED',
          id,
          `username=${targetUsername}${rootSigner ? ` manifestV=${state.manifest?.version ?? ''}` : ''}`,
          {
            ed25519Secret: unlocked.edSecret,
            mlDsa87Secret: unlocked.pqSecret,
          },
        );
        await this.storage.write(state);
        return { manifestVersion: state.manifest?.version ?? null };
      } finally {
        this.disposeUnlocked(rootSigner);
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async exportBackup(passphrase: string, profile: KdfProfileId = 'standard'): Promise<BackupBundle> {
    if (typeof passphrase !== 'string' || passphrase.length < 10) {
      throw new HisnError('WEAK_PASSWORD', 'عبارة مرور النسخة الاحتياطية يجب أن لا تقل عن 10 أحرف.');
    }
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const kdf = KDF_PROFILES[profile];
      const salt = randomBytes(32);
      const derived = await derivePasswordKeys(passphrase, salt, kdf, `backup:${state.vaultId}`);
      const plaintext = utf8ToBytes(JSON.stringify(state));
      try {
        const envelope = encryptEnvelope(
          plaintext,
          derived,
          `backup:${state.vaultId}`,
          'cascade-aes256gcmsiv-xchacha20poly1305',
        );
        const integritySha512 = sha512Base64Url(utf8ToBytes(envelope.ct));
        this.appendAudit(
          state,
          'BACKUP_EXPORTED',
          null,
          `profile=${profile} accounts=${Object.keys(state.accounts).length}`,
        );
        await this.storage.write(state);
        return {
          schema: 'hisn-backup/v3',
          vaultId: state.vaultId,
          exportedAt: new Date().toISOString(),
          kdf: {
            alg: 'argon2id',
            m: kdf.m,
            t: kdf.t,
            p: kdf.p,
            salt: bytesToBase64Url(salt),
            profile,
          },
          integritySha512,
          envelope,
        };
      } finally {
        zeroize(salt, plaintext, derived.aesSivKey, derived.xchachaKey, derived.authVerifier);
      }
    });
  }

  async importBackup(
    bundle: BackupBundle,
    passphrase: string,
    ownerAuth?: AuthorityCredentials,
  ): Promise<VaultState> {
    if (
      !bundle ||
      bundle.schema !== 'hisn-backup/v3' ||
      typeof bundle.vaultId !== 'string' ||
      bundle.vaultId.length !== 36 ||
      !UUID_V4_PATTERN.test(bundle.vaultId) ||
      typeof bundle.integritySha512 !== 'string' ||
      bundle.integritySha512.length !== 86 ||
      !BASE64URL_PATTERN.test(bundle.integritySha512) ||
      !bundle.envelope ||
      typeof bundle.envelope.ct !== 'string' ||
      bundle.envelope.ct.length > MAX_BACKUP_CIPHERTEXT_BASE64_CHARS ||
      !bundle.kdf ||
      typeof bundle.kdf.salt !== 'string' ||
      bundle.kdf.salt.length !== 43 ||
      !BASE64URL_PATTERN.test(bundle.kdf.salt)
    ) {
      throw new HisnError('BACKUP_INVALID', 'ملف النسخة الاحتياطية غير صالح أو يتجاوز حدود الحجم والبنية المسموحة.');
    }
    validateCipherEnvelopeShape(bundle.envelope, 'غلاف النسخة الاحتياطية');

    return this.storage.withLock(async () => {
      const existing = await this.storage.read();
      let actingOwner: UnlockedAccount | null = null;
      let salt: Uint8Array | null = null;
      let derived: Awaited<ReturnType<typeof derivePasswordKeys>> | null = null;
      let plaintext: Uint8Array | null = null;

      try {
        if (existing && (Object.keys(existing.accounts).length > 0 || existing.rootOwnerId !== null)) {
          if (!ownerAuth) {
            throw new HisnError(
              'FORBIDDEN',
              'لا يمكن استبدال خزنة قائمة بدون مصادقة المالك الجذري (ownerAuth).',
            );
          }
          actingOwner = await this.authenticateAndUnlock(
            existing,
            ownerAuth.username,
            ownerAuth.password,
            ownerAuth.totpCode,
            Date.now(),
            undefined,
            { allowAuditRecovery: true },
          );
          if (actingOwner.record.id !== existing.rootOwnerId || actingOwner.record.role !== 'owner') {
            throw new HisnError('FORBIDDEN', 'فقط المالك الجذري للخزنة الحالية يمكنه استبدالها بنسخة احتياطية.');
          }
        }

        assertValidKdfParams(bundle.kdf);
        const actualIntegrity = sha512Base64Url(utf8ToBytes(bundle.envelope.ct));
        if (!constantTimeEqual(utf8ToBytes(actualIntegrity), utf8ToBytes(bundle.integritySha512))) {
          throw new HisnError('CRYPTO_INTEGRITY', 'فشل فحص سلامة SHA-512 للنسخة الاحتياطية (قد تكون معدّلة).');
        }

        salt = base64UrlToBytes(bundle.kdf.salt);
        derived = await derivePasswordKeys(passphrase, salt, bundle.kdf, `backup:${bundle.vaultId}`);
        plaintext = decryptEnvelope(bundle.envelope, derived, `backup:${bundle.vaultId}`);
        const restored: unknown = JSON.parse(bytesToUtf8(plaintext));
        validateVaultStateSchema(restored);
        if (restored.vaultId !== bundle.vaultId) {
          throw new HisnError('CRYPTO_INTEGRITY', 'معرّف الخزنة داخل النسخة لا يطابق معرّف النسخة الخارجي المرتبط بالتشفير.');
        }
        if (
          existing &&
          existing.rootOwnerId !== null &&
          existing.vaultId === restored.vaultId &&
          (
            existing.rootOwnerId !== restored.rootOwnerId ||
            !existing.rootOwnerPublicKeys ||
            !restored.rootOwnerPublicKeys ||
            !publicKeysEqual(existing.rootOwnerPublicKeys, restored.rootOwnerPublicKeys)
          )
        ) {
          throw new HisnError('CRYPTO_INTEGRITY', 'ترفض الاستعادة تغيير هوية المالك الجذري داخل معرّف الخزنة نفسه.');
        }
        const mCheck = this.verifyManifestInternal(restored);
        if (!mCheck.valid) {
          throw new HisnError('CRYPTO_INTEGRITY', `النسخة الاحتياطية تفشل فحص المانيفست: ${mCheck.reason}`);
        }
        const backupIntegrity = this.integrityEngine.verify(
          restored,
          mCheck,
          this.verifyRootPin(restored),
        );
        if (!backupIntegrity.valid) {
          throw new HisnError(
            'CRYPTO_INTEGRITY',
            `النسخة الاحتياطية تفشل فحص سجل التدقيق أو الإبطالات: ${backupIntegrity.issues.join(' | ')}`,
          );
        }
        const sameVaultOwner =
          Boolean(
            actingOwner &&
            existing &&
            existing.vaultId === restored.vaultId &&
            existing.rootOwnerId === restored.rootOwnerId &&
            actingOwner.record.id === restored.rootOwnerId &&
            existing.rootOwnerPublicKeys &&
            restored.rootOwnerPublicKeys &&
            publicKeysEqual(existing.rootOwnerPublicKeys, restored.rootOwnerPublicKeys),
          );
        this.appendAudit(
          restored,
          'BACKUP_IMPORTED',
          sameVaultOwner ? actingOwner!.record.id : null,
          `sourceVault=${bundle.vaultId}`,
          sameVaultOwner
            ? { ed25519Secret: actingOwner!.edSecret, mlDsa87Secret: actingOwner!.pqSecret }
            : undefined,
        );
        await this.storage.write(restored);
        return restored;
      } catch (err) {
        if (err instanceof HisnError) throw err;
        throw new HisnError('BACKUP_INVALID', 'عبارة المرور غير صحيحة أو النسخة الاحتياطية تالفة.');
      } finally {
        this.disposeUnlocked(actingOwner);
        zeroize(salt, plaintext, derived?.aesSivKey, derived?.xchachaKey, derived?.authVerifier);
      }
    });
  }

  /**
   * CRITICAL FIX #1:
   * - Missing `auditCheckpoint` in a populated vault MUST FAIL!
   * - Any entry whose type is in `ALWAYS_SIGNED_AUDIT_TYPES` MUST have `expectSig === true`
   *   AND valid Ed25519 + ML-DSA-87 signatures (prevents setting expectSig:false + recomputing chain!).
   * - Verifies both internal and optional external `SignedAuditCheckpoint`.
   */
  async verifyAuditLog(externalCheckpoint?: SignedAuditCheckpoint): Promise<AuditVerificationResult> {
    let state: VaultState | null;
    try {
      state = await this.storage.read();
    } catch (err) {
      if (err instanceof HisnError && (err.code === 'CRYPTO_INTEGRITY' || err.code === 'CAPACITY_EXCEEDED')) {
        return {
          valid: false,
          totalEntries: 0,
          signedEntries: 0,
          checkpointVerified: false,
          brokenAtIndex: 0,
          reason: err.message,
        };
      }
      throw err;
    }
    return verifyAuditLogState(state, externalCheckpoint);
  }

  /**
   * CRITICAL FIX #5:
   * Clearing a populated vault strictly requires verified root-owner credentials
   * so callers cannot bypass importBackup authorization by calling wipeVault() first!
   */
  async wipeVault(ownerAuth?: AuthorityCredentials): Promise<void> {
    await this.storage.withLock(async () => {
      const existing = await this.storage.read();
      if (existing && (Object.keys(existing.accounts).length > 0 || existing.rootOwnerId !== null)) {
        if (!ownerAuth) {
          throw new HisnError('FORBIDDEN', 'لا يمكن مسح خزنة تحتوي على حسابات بدون مصادقة المالك الجذري.');
        }
        const owner = await this.authenticateAndUnlock(
          existing,
          ownerAuth.username,
          ownerAuth.password,
          ownerAuth.totpCode,
          Date.now(),
          undefined,
          { allowAuditRecovery: true },
        );
        try {
          if (owner.record.id !== existing.rootOwnerId || owner.record.role !== 'owner') {
            throw new HisnError('FORBIDDEN', 'فقط المالك الجذري للخزنة يمكنه مسحها.');
          }
        } finally {
          this.disposeUnlocked(owner);
        }
      }
      await this.storage.clear();
    });
  }
}
