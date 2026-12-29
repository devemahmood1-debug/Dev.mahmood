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
  strictBase64UrlToBytes,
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
  BackupImportOptions,
  CipherEnvelope,
  CipherSuiteId,
  DeviceChallenge,
  HisnError,
  KdfProfileId,
  KeyWrapRecord,
  LoginResult,
  ManifestAccountGrant,
  OwnerApprovalToken,
  Permission,
  PolicyConfigSnapshot,
  ROLE_PERMISSIONS,
  RecoveryWrapRecord,
  RegisterResult,
  SealedMessageBundle,
  SessionClaims,
  SignedAuditCheckpoint,
  SignedVaultManifest,
  StorageAdapter,
  UnsealResult,
  VaultIntegrityResult,
  VaultState,
  VerifiedSession,
} from './types.ts';
import {
  AuditExportReport,
  appendAuditEntry,
  buildAuditExportReport,
  canonicalAuditContent,
  canonicalCheckpointContent,
  createSignedAuditCheckpoint,
  getKnownSigningKeys,
  verifyAuditLogState,
} from './audit/audit-engine.ts';
import { ChallengeStore, DeviceProof, SessionEngine } from './authentication/session-engine.ts';
import { TotpEngine } from './authentication/totp-engine.ts';
import { PermissionEngine } from './authorization/permission-engine.ts';
import {
  AbacPolicy,
  AccessDecision,
  PolicyEngine,
  computePolicyConfigHash,
} from './authorization/policy-engine.ts';
import { SecurityHealthReport, buildSecurityHealthReport } from './health.ts';
import { normalizeDeviceId } from './identity/identity-validator.ts';
import { IntegrityEngine } from './integrity/integrity-engine.ts';
import { KeyManager } from './keys/key-manager.ts';
import { VaultEngine } from './vault/vault-engine.ts';
import {
  CRYPTO_KEY_LENGTHS,
  pruneRevokedTokens,
  validateAccountPrivatePayloadSchema,
  validateBackupBundleSchema,
  validateVaultStateSchema,
} from './validation.ts';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_ROLES = new Set<AccountRole>(['owner', 'admin', 'member', 'viewer']);
const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
const MAX_SECRET_KEY_LEN = 128;
const MAX_SECRET_VAL_LEN = 64 * 1024;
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
  /** Optional pluggable challenge store for single-use device proof nonces */
  challengeStore?: ChallengeStore;
  /**
   * When true, fails closed on populated vaults that do not contain a persisted,
   * integrity-verified `policyConfig` snapshot.
   */
  requirePolicyConfig?: boolean;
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

/**
 * Safe options accepted by vault data operations (`getSecret`, `getSecrets`, `setSecret`, `deleteSecret`, `unsealMessage`).
 * Intentionally omits `resource` and `action` so callers can NEVER spoof authorization targets (confused-deputy defense).
 */
export interface VaultOperationOptions {
  ownerApproval?: OwnerApprovalToken;
  deviceProof?: DeviceProof;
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

function canonicalPolicyConfigContent(
  pc: Pick<PolicyConfigSnapshot, 'v' | 'version' | 'hash' | 'updatedAt' | 'signerId'>,
  vaultId: string,
): Uint8Array {
  return utf8ToBytes(JSON.stringify([pc.v, pc.version, vaultId, pc.hash, pc.updatedAt, pc.signerId ?? '']));
}

interface LatestPolicyAuditEvidence {
  exists: boolean;
  valid: boolean;
  version: number | null;
  count: number | null;
  hashPrefix: string | null;
  signerId: string | null;
  index: number | null;
  reason: string | null;
}

/**
 * Binds the active policy snapshot to the latest root-owner-signed policy audit event.
 * This detects policyConfig-only rollback while preserving the documented external-anchor
 * requirement for whole-vault rollback.
 */
function verifyLatestPolicyConfigAuditEvidence(state: VaultState): LatestPolicyAuditEvidence {
  let latestIndex = -1;
  for (let i = state.auditLog.length - 1; i >= 0; i--) {
    if (state.auditLog[i]?.type === 'POLICY_CONFIG_UPDATED') {
      latestIndex = i;
      break;
    }
  }

  if (latestIndex === -1) {
    return {
      exists: false,
      valid: true,
      version: null,
      count: null,
      hashPrefix: null,
      signerId: null,
      index: null,
      reason: null,
    };
  }

  const invalid = (reason: string): LatestPolicyAuditEvidence => ({
    exists: true,
    valid: false,
    version: null,
    count: null,
    hashPrefix: null,
    signerId: null,
    index: latestIndex,
    reason,
  });
  const event = state.auditLog[latestIndex];
  if (
    !event ||
    event.index !== latestIndex ||
    event.type !== 'POLICY_CONFIG_UPDATED' ||
    event.expectSig !== true ||
    !event.actorId ||
    event.actorId !== state.rootOwnerId ||
    typeof event.detail !== 'string'
  ) {
    return invalid('آخر حدث لتحديث سياسات ABAC ليس حدثاً صالحاً وموقّعاً من المالك الجذري.');
  }

  const match = /^version=(\d+)\s+count=(\d+)\s+hash=([A-Za-z0-9_-]{16,86})$/.exec(event.detail);
  if (!match) {
    return invalid('صيغة آخر حدث موقّع لتحديث سياسات ABAC غير معروفة أو تالفة.');
  }
  const version = Number(match[1]);
  const count = Number(match[2]);
  const hashPrefix = match[3];
  if (
    !Number.isSafeInteger(version) ||
    version < 1 ||
    !Number.isSafeInteger(count) ||
    count < 0
  ) {
    return invalid('إصدار أو عدد سياسات ABAC في سجل التدقيق غير صالح.');
  }

  const eventKeys = getKnownSigningKeys(state, event.actorId);
  if (!eventKeys || !event.ed25519Sig || !event.mlDsa87Sig) {
    return invalid('مفاتيح أو تواقيع آخر حدث لتحديث سياسات ABAC مفقودة.');
  }

  try {
    const eventHash = sha512Base64Url(
      canonicalAuditContent({
        index: event.index,
        timestamp: event.timestamp,
        type: event.type,
        actorId: event.actorId,
        detail: event.detail,
        prevHash: event.prevHash,
        expectSig: event.expectSig,
      }),
    );
    if (!constantTimeEqual(utf8ToBytes(eventHash), utf8ToBytes(event.hash))) {
      return invalid('بصمة آخر حدث لتحديث سياسات ABAC لا تطابق محتواه القانوني.');
    }
    const eventSignature = hybridVerify(
      utf8ToBytes(event.hash),
      strictBase64UrlToBytes(event.ed25519Sig),
      strictBase64UrlToBytes(event.mlDsa87Sig),
      strictBase64UrlToBytes(eventKeys.ed25519),
      strictBase64UrlToBytes(eventKeys.mlDsa87),
    );
    if (!eventSignature.ed25519 || !eventSignature.mlDsa87) {
      return invalid('التوقيع الهجين لآخر حدث لتحديث سياسات ABAC غير صالح.');
    }
  } catch {
    return invalid('تعذر التحقق من البصمة أو التوقيع الهجين لآخر حدث لتحديث سياسات ABAC.');
  }

  const checkpoint = state.auditCheckpoint;
  if (
    !checkpoint ||
    !Number.isSafeInteger(checkpoint.index) ||
    !Number.isSafeInteger(checkpoint.length) ||
    checkpoint.length !== checkpoint.index + 1 ||
    checkpoint.index < latestIndex ||
    checkpoint.index >= state.auditLog.length ||
    !Number.isSafeInteger(checkpoint.signedCount) ||
    checkpoint.signedCount < 1
  ) {
    return invalid('نقطة تثبيت سجل التدقيق لا تغطي آخر حدث لتحديث سياسات ABAC.');
  }

  const checkpointHead = state.auditLog[checkpoint.index];
  const checkpointKeys = getKnownSigningKeys(state, checkpoint.signerId);
  if (
    !checkpointHead ||
    checkpointHead.index !== checkpoint.index ||
    !constantTimeEqual(utf8ToBytes(checkpointHead.hash), utf8ToBytes(checkpoint.headHash)) ||
    !checkpointKeys
  ) {
    return invalid('رأس نقطة تثبيت سجل التدقيق أو مفاتيح موقّعها غير متطابقة.');
  }

  const expectedEventPrevHash = latestIndex === 0 ? 'GENESIS' : state.auditLog[latestIndex - 1]?.hash;
  if (!expectedEventPrevHash || !constantTimeEqual(utf8ToBytes(event.prevHash), utf8ToBytes(expectedEventPrevHash))) {
    return invalid('آخر حدث سياسة موقّع غير متصل بالسجل السابق.');
  }
  let chainHash = event.hash;
  for (let i = latestIndex + 1; i <= checkpoint.index; i++) {
    const chainedEvent = state.auditLog[i];
    if (
      !chainedEvent ||
      chainedEvent.index !== i ||
      !constantTimeEqual(utf8ToBytes(chainedEvent.prevHash), utf8ToBytes(chainHash))
    ) {
      return invalid('سلسلة سجل التدقيق بين تحديث السياسة ونقطة التثبيت غير متصلة.');
    }
    const chainedHash = sha512Base64Url(
      canonicalAuditContent({
        index: chainedEvent.index,
        timestamp: chainedEvent.timestamp,
        type: chainedEvent.type,
        actorId: chainedEvent.actorId,
        detail: chainedEvent.detail,
        prevHash: chainedEvent.prevHash,
        expectSig: chainedEvent.expectSig,
      }),
    );
    if (!constantTimeEqual(utf8ToBytes(chainedHash), utf8ToBytes(chainedEvent.hash))) {
      return invalid('فشلت إعادة حساب سلسلة سجل التدقيق بين تحديث السياسة ونقطة التثبيت.');
    }
    chainHash = chainedEvent.hash;
  }
  if (!constantTimeEqual(utf8ToBytes(chainHash), utf8ToBytes(checkpoint.headHash))) {
    return invalid('رأس نقطة التثبيت لا يرتبط بآخر حدث موقّع لتحديث سياسات ABAC.');
  }

  try {
    const checkpointSignature = hybridVerify(
      canonicalCheckpointContent({
        index: checkpoint.index,
        length: checkpoint.length,
        headHash: checkpoint.headHash,
        signedCount: checkpoint.signedCount,
        signerId: checkpoint.signerId,
        timestamp: checkpoint.timestamp,
      }),
      strictBase64UrlToBytes(checkpoint.ed25519Sig),
      strictBase64UrlToBytes(checkpoint.mlDsa87Sig),
      strictBase64UrlToBytes(checkpointKeys.ed25519),
      strictBase64UrlToBytes(checkpointKeys.mlDsa87),
    );
    if (!checkpointSignature.ed25519 || !checkpointSignature.mlDsa87) {
      return invalid('التوقيع الهجين لنقطة تثبيت سجل التدقيق غير صالح.');
    }
  } catch {
    return invalid('تعذر التحقق من التوقيع الهجين لنقطة تثبيت سجل التدقيق.');
  }

  return {
    exists: true,
    valid: true,
    version,
    count,
    hashPrefix,
    signerId: event.actorId,
    index: latestIndex,
    reason: null,
  };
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
  private readonly requirePolicyConfig: boolean;
  private loadedPolicyFingerprint: string | null = null;
  private loadedPolicyVaultId: string | null = null;
  private activePolicyVaultId: string | null = null;
  private readonly observedPolicyVaultIds = new Set<string>();
  private readonly observedBootstrapPolicyHashes = new Map<string, string>();
  private readonly policy: PolicyEngine = new PolicyEngine();
  private readonly permissionEngine: PermissionEngine = new PermissionEngine(this.policy);
  private readonly sessionEngine: SessionEngine;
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
    if (options.minManifestVersion !== undefined) {
      if (
        typeof options.minManifestVersion !== 'number' ||
        !Number.isSafeInteger(options.minManifestVersion) ||
        options.minManifestVersion < 1
      ) {
        throw new HisnError(
          'INVALID_INPUT',
          'قيمة minManifestVersion غير صالحة (يجب أن تكون عدداً صحيحاً موجباً >= 1).',
        );
      }
      this.minManifestVersion = options.minManifestVersion;
    } else {
      this.minManifestVersion = null;
    }
    this.requirePolicyConfig = options.requirePolicyConfig === true;
    this.sessionEngine = new SessionEngine(options.challengeStore);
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

  async init(options?: {
    kdfProfile?: KdfProfileId;
    cipherSuite?: CipherSuiteId;
    policies?: readonly AbacPolicy[];
  }): Promise<VaultState> {
    return this.storage.withLock(async () => {
      const existing = await this.storage.read();
      if (existing) {
        if (options?.policies !== undefined) {
          const requestedPolicies = new PolicyEngine();
          requestedPolicies.replacePolicies(options.policies);
          const requestedHash = computePolicyConfigHash(requestedPolicies.listPolicies());

          if (existing.policyBootstrap) {
            // A pending bootstrap is unsigned; only the exact policy set originally staged may be re-supplied.
            if (!constantTimeEqual(utf8ToBytes(requestedHash), utf8ToBytes(existing.policyBootstrap.hash))) {
              throw new HisnError(
                'FORBIDDEN',
                'الخزنة تحتوي بيان تهيئة سياسات معلّقاً؛ يجب أن تطابق السياسات المقدمة البصمة المحفوظة أو تتركها غير محددة ليتم تحميلها تلقائياً.',
              );
            }
          } else if (existing.policyConfig) {
            // Idempotent reopen: accepting the exact signed policy set does not modify the vault.
            // Any actual policy change remains restricted to root-owner-authenticated persistPolicies().
            if (!constantTimeEqual(utf8ToBytes(requestedHash), utf8ToBytes(existing.policyConfig.hash))) {
              throw new HisnError(
                'FORBIDDEN',
                'قائمة السياسات المقدمة تختلف عن لقطة ABAC الموقّعة؛ استخدم persistPolicies() بمصادقة المالك الجذري لتغييرها.',
              );
            }
          } else if (options.policies.length > 0) {
            throw new HisnError(
              'FORBIDDEN',
              'سياسات التهيئة مسموحة فقط عند إنشاء خزنة جديدة؛ لا يمكن حقنها في خزنة قائمة أو قديمة بلا توقيع.',
            );
          }
        }
        this.assertPolicyConfigValid(existing, true);
        return existing;
      }

      // Validate the complete bootstrap set before committing it to an empty vault.
      const stagedPolicies = new PolicyEngine();
      for (const policy of options?.policies ?? []) {
        stagedPolicies.addPolicy(policy);
      }
      const normalizedPolicies = stagedPolicies.listPolicies();
      const state = this.createInitialState(options);
      if (normalizedPolicies.length > 0) {
        state.policyBootstrap = {
          v: 1,
          hash: computePolicyConfigHash(normalizedPolicies),
          policies: normalizedPolicies,
        };
      }
      await this.storage.write(state);
      this.observePolicyVault(state);
      this.policy.replacePolicies(normalizedPolicies);
      if (state.policyBootstrap) {
        this.observedBootstrapPolicyHashes.set(state.vaultId, state.policyBootstrap.hash);
        this.loadedPolicyVaultId = state.vaultId;
        this.loadedPolicyFingerprint = `${state.vaultId}:bootstrap:${state.policyBootstrap.hash}`;
      }
      return state;
    });
  }

  private async ensureStateUnlocked(): Promise<VaultState> {
    const existing = await this.storage.read();
    if (existing) {
      this.syncPersistedPoliciesIfPresent(existing);
      return existing;
    }
    const state = this.createInitialState();
    this.observePolicyVault(state);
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
    try {
      const check = hybridVerify(
        canonicalSelfCertContent({
          v: cert.v,
          vaultId: cert.vaultId,
          id: cert.id,
          username: cert.username,
          role: cert.role,
          publicKeys: cert.publicKeys,
        }),
        strictBase64UrlToBytes(cert.ed25519Sig),
        strictBase64UrlToBytes(cert.mlDsa87Sig),
        strictBase64UrlToBytes(acc.publicKeys.ed25519),
        strictBase64UrlToBytes(acc.publicKeys.mlDsa87),
      );
      return check.ed25519 && check.mlDsa87;
    } catch {
      return false;
    }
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

    let sigCheck: { ed25519: boolean; mlDsa87: boolean };
    try {
      sigCheck = hybridVerify(
        canonicalManifestContent({
          v: m.v,
          version: m.version,
          vaultId: m.vaultId,
          rootOwnerId: m.rootOwnerId,
          updatedAt: m.updatedAt,
          accountGrants: m.accountGrants,
        }),
        strictBase64UrlToBytes(m.ed25519Sig),
        strictBase64UrlToBytes(m.mlDsa87Sig),
        strictBase64UrlToBytes(state.rootOwnerPublicKeys.ed25519),
        strictBase64UrlToBytes(state.rootOwnerPublicKeys.mlDsa87),
      );
    } catch {
      return { valid: false, reason: 'ترميز توقيع المانيفست أو مفاتيح المالك الجذري غير قياسي أو تالف.' };
    }
    if (!sigCheck.ed25519 || !sigCheck.mlDsa87) {
      return { valid: false, reason: 'فشل التحقق من التوقيع الهجين لمانيفست صلاحيات الخزنة.' };
    }

    const rootAcc = this.getAccountById(state, state.rootOwnerId);
    if (!rootAcc) {
      return { valid: false, reason: 'حساب المالك الجذري (rootOwnerId) مفقود من جدول الحسابات.' };
    }
    if (rootAcc.role !== 'owner' || !publicKeysEqual(rootAcc.publicKeys, state.rootOwnerPublicKeys)) {
      return { valid: false, reason: 'تم تعديل دور أو مفاتيح المالك الجذري داخل ملف الخزنة.' };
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

  private verifyPolicyConfigInternal(state: VaultState): { valid: boolean; reason: string | null } {
    const pc = state.policyConfig;
    const pending = state.policyBootstrap;
    const hasAccounts = Object.keys(state.accounts).length > 0;
    const policyWasEverPersisted =
      this.observedPolicyVaultIds.has(state.vaultId) ||
      state.auditLog.some((e) => e.type === 'POLICY_CONFIG_UPDATED');

    if (pending) {
      if (
        pc ||
        hasAccounts ||
        state.rootOwnerId !== null ||
        state.rootOwnerPublicKeys !== null ||
        state.manifest !== null
      ) {
        return { valid: false, reason: 'بيانات تهيئة السياسات المعلّقة موجودة خارج مرحلة إنشاء الخزنة الفارغة.' };
      }
      let pendingHash: string;
      try {
        pendingHash = computePolicyConfigHash(pending.policies);
      } catch {
        return { valid: false, reason: 'قائمة سياسات التهيئة المعلّقة تالفة.' };
      }
      if (!constantTimeEqual(utf8ToBytes(pendingHash), utf8ToBytes(pending.hash))) {
        return { valid: false, reason: 'فشل التحقق من بصمة سياسات التهيئة المعلّقة.' };
      }
      const previouslyObservedHash = this.observedBootstrapPolicyHashes.get(state.vaultId);
      if (previouslyObservedHash && previouslyObservedHash !== pending.hash) {
        return { valid: false, reason: 'تغيرت بصمة بيان تهيئة السياسات بعد أن اعتمدها مثيل النواة الحالي.' };
      }
    }

    if (!pc) {
      if (this.observedBootstrapPolicyHashes.has(state.vaultId) && !pending) {
        return {
          valid: false,
          reason: 'تم حذف بيان تهيئة سياسات ABAC قبل اعتماد المالك الجذري.',
        };
      }
      if (policyWasEverPersisted) {
        return {
          valid: false,
          reason: 'تم حذف إعدادات سياسات ABAC الموقّعة (policyConfig) بعد تفعيلها في هذه الخزنة.',
        };
      }
      if (this.requirePolicyConfig && hasAccounts) {
        return {
          valid: false,
          reason: 'إعدادات سياسات ABAC المطلوبة (policyConfig) مفقودة في الخزنة.',
        };
      }
      return { valid: true, reason: null };
    }

    let computedHash: string;
    try {
      computedHash = computePolicyConfigHash(pc.policies);
    } catch {
      return { valid: false, reason: 'بنية سياسات ABAC المحفوظة تالفة ولا يمكن التحقق منها.' };
    }
    if (!constantTimeEqual(utf8ToBytes(computedHash), utf8ToBytes(pc.hash))) {
      return {
        valid: false,
        reason: 'فشل التحقق من بصمة SHA-512 لسياسات ABAC المحفوظة (قد تكون معدّلة).',
      };
    }

    // Mandatory hybrid signature on EVERY persisted policyConfig snapshot (never hash-only!)
    if (!pc.ed25519Sig || !pc.mlDsa87Sig || !pc.signerId) {
      return {
        valid: false,
        reason: 'إعدادات سياسات ABAC المحفوظة تفتقر إلى توقيع المالك الجذري الإلزامي.',
      };
    }
    if (!state.rootOwnerId || !state.rootOwnerPublicKeys || pc.signerId !== state.rootOwnerId) {
      return { valid: false, reason: 'موقّع إعدادات سياسات ABAC ليس المالك الجذري للخزنة.' };
    }
    let check: { ed25519: boolean; mlDsa87: boolean };
    try {
      check = hybridVerify(
        canonicalPolicyConfigContent(pc, state.vaultId),
        strictBase64UrlToBytes(pc.ed25519Sig),
        strictBase64UrlToBytes(pc.mlDsa87Sig),
        strictBase64UrlToBytes(state.rootOwnerPublicKeys.ed25519),
        strictBase64UrlToBytes(state.rootOwnerPublicKeys.mlDsa87),
      );
    } catch {
      return { valid: false, reason: 'ترميز توقيع إعدادات سياسات ABAC تالف.' };
    }
    if (!check.ed25519 || !check.mlDsa87) {
      return { valid: false, reason: 'فشل التحقق من التوقيع الهجين (Ed25519 + ML-DSA-87) لإعدادات سياسات ABAC.' };
    }

    const auditEvidence = verifyLatestPolicyConfigAuditEvidence(state);
    if (!auditEvidence.valid) {
      return {
        valid: false,
        reason: auditEvidence.reason ?? 'فشل التحقق من مرجع سجل التدقيق لإعدادات سياسات ABAC.',
      };
    }
    if (
      !auditEvidence.exists ||
      auditEvidence.version !== pc.version ||
      auditEvidence.count !== pc.policies.length ||
      !auditEvidence.hashPrefix ||
      !pc.hash.startsWith(auditEvidence.hashPrefix) ||
      auditEvidence.signerId !== pc.signerId
    ) {
      return {
        valid: false,
        reason: 'لقطة سياسات ABAC لا تطابق أحدث حدث تحديث موقّع في سجل التدقيق؛ قد تكون قديمة أو مستبدلة.',
      };
    }

    return { valid: true, reason: null };
  }

  private resetPolicyState(clearObserved = true): void {
    this.policy.clearPolicies();
    this.loadedPolicyFingerprint = null;
    this.loadedPolicyVaultId = null;
    if (clearObserved) {
      this.observedPolicyVaultIds.clear();
      this.observedBootstrapPolicyHashes.clear();
      this.activePolicyVaultId = null;
    }
  }

  private observePolicyVault(state: VaultState): void {
    // Track even vaults without policyConfig: bootstrap-only in-memory policies must
    // never bleed into a different vault that happens to have no persisted policy snapshot.
    if (this.activePolicyVaultId !== null && this.activePolicyVaultId !== state.vaultId) {
      this.resetPolicyState(false);
    }
    this.activePolicyVaultId = state.vaultId;
  }

  private syncPersistedPoliciesIfPresent(state: VaultState): void {
    this.observePolicyVault(state);
    if (this.loadedPolicyVaultId !== null && this.loadedPolicyVaultId !== state.vaultId) {
      this.resetPolicyState(false);
    }

    const pc = state.policyConfig;
    const pending = state.policyBootstrap;
    const mustCheck =
      Boolean(pc) ||
      Boolean(pending) ||
      this.observedPolicyVaultIds.has(state.vaultId) ||
      this.observedBootstrapPolicyHashes.has(state.vaultId) ||
      state.auditLog.some((e) => e.type === 'POLICY_CONFIG_UPDATED');
    if (!mustCheck) return;

    const check = this.verifyPolicyConfigInternal(state);
    if (!check.valid) {
      throw new HisnError('CRYPTO_INTEGRITY', check.reason ?? 'فشل التحقق من سلامة سياسات ABAC المحفوظة.');
    }

    if (pending) {
      this.observedBootstrapPolicyHashes.set(state.vaultId, pending.hash);
      const fp = `${state.vaultId}:bootstrap:${pending.hash}`;
      if (this.loadedPolicyFingerprint !== fp) {
        this.policy.replacePolicies(pending.policies);
        this.loadedPolicyFingerprint = fp;
        this.loadedPolicyVaultId = state.vaultId;
      }
      return;
    }

    if (pc) {
      this.observedBootstrapPolicyHashes.delete(state.vaultId);
      this.observedPolicyVaultIds.add(state.vaultId);
      const fp = `${state.vaultId}:${pc.version}:${pc.hash}`;
      if (this.loadedPolicyFingerprint !== fp) {
        this.policy.replacePolicies(pc.policies);
        this.loadedPolicyFingerprint = fp;
        this.loadedPolicyVaultId = state.vaultId;
      }
    }
  }

  private assertPolicyConfigValid(state: VaultState, forceReload = false): void {
    this.observePolicyVault(state);
    if (this.loadedPolicyVaultId !== null && this.loadedPolicyVaultId !== state.vaultId) {
      this.resetPolicyState(false);
    }

    const check = this.verifyPolicyConfigInternal(state);
    if (!check.valid) {
      throw new HisnError('CRYPTO_INTEGRITY', check.reason ?? 'فشل التحقق من سلامة سياسات ABAC المحفوظة.');
    }

    const pending = state.policyBootstrap;
    const pc = state.policyConfig;
    if (pending) {
      this.observedBootstrapPolicyHashes.set(state.vaultId, pending.hash);
      const fp = `${state.vaultId}:bootstrap:${pending.hash}`;
      if (forceReload || this.loadedPolicyFingerprint !== fp) {
        this.policy.replacePolicies(pending.policies);
        this.loadedPolicyFingerprint = fp;
        this.loadedPolicyVaultId = state.vaultId;
      }
      return;
    }

    if (pc) {
      this.observedBootstrapPolicyHashes.delete(state.vaultId);
      this.observedPolicyVaultIds.add(state.vaultId);
      const fp = `${state.vaultId}:${pc.version}:${pc.hash}`;
      if (forceReload || this.loadedPolicyFingerprint !== fp) {
        this.policy.replacePolicies(pc.policies);
        this.loadedPolicyFingerprint = fp;
        this.loadedPolicyVaultId = state.vaultId;
      }
    } else if (forceReload && this.loadedPolicyVaultId !== null) {
      this.resetPolicyState(false);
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
      const parsed: unknown = JSON.parse(bytesToUtf8(raw));
      validateAccountPrivatePayloadSchema(parsed, {
        accountId: record.id,
        username: record.username,
        vaultId: state.vaultId,
        publicKeys: record.publicKeys,
      });

      if (!publicKeysEqual(parsed.publicKeys, record.publicKeys)) {
        throw new HisnError('CRYPTO_INTEGRITY', 'تم اكتشاف تعديل في معرّف الحساب أو مفاتيحه العامة داخل ملف الخزنة.');
      }

      return parsed;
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
    options?: { allowMissingOrInvalidPolicy?: boolean },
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
        // Persist replay-protection counter SOLELY inside encrypted payload AND flush durably BEFORE any
        // subsequent device proof, authorization gate, or storage write so a later failure cannot enable replay!
        payload.totpLastStepUsed = totpCheck.matchedStep;
        record.totp.enabled = true;
        record.totp.lastStepUsed = -1;
        record.encryptedPayload = this.encryptPayload(dek, payload, record.id, record.encryptedPayload.suite);
        record.updatedAt = new Date(nowMs).toISOString();
        await this.storage.write(state);
        mfaVerified = true;
      }

      if (!options?.allowMissingOrInvalidPolicy) {
        this.assertPolicyConfigValid(state);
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
        let bootstrapPolicySnapshot: PolicyConfigSnapshot | null = null;
        if (isFirstAccount) {
          state.rootOwnerId = accountId;
          state.rootOwnerPublicKeys = { ...publicKeys };
          state.manifest = this.signManifest(state, {
            id: accountId,
            edSecret: identity.ed25519Secret,
            pqSecret: identity.mlDsa87Secret,
          }, [username]);
          rootFp = rootOwnerFingerprint(publicKeys.ed25519, publicKeys.mlDsa87);

          // Persist bootstrap ABAC policies atomically with the first root-owner account.
          // This prevents a registered vault from carrying an unsigned, memory-only policy set.
          const bootstrapPolicies = state.policyBootstrap?.policies ?? [];
          if (bootstrapPolicies.length > 0) {
            const bootstrapEngine = new PolicyEngine();
            bootstrapEngine.replacePolicies(bootstrapPolicies);
            const base = bootstrapEngine.exportPolicySnapshot(1);
            const unsignedSnapshot: PolicyConfigSnapshot = {
              ...base,
              signerId: accountId,
              ed25519Sig: '',
              mlDsa87Sig: '',
            };
            const signatures = hybridSign(
              canonicalPolicyConfigContent(unsignedSnapshot, state.vaultId),
              identity.ed25519Secret,
              identity.mlDsa87Secret,
            );
            const snapshot: PolicyConfigSnapshot = {
              ...base,
              signerId: accountId,
              ed25519Sig: bytesToBase64Url(signatures.ed25519Sig),
              mlDsa87Sig: bytesToBase64Url(signatures.mlDsa87Sig),
            };
            state.policyConfig = snapshot;
            delete state.policyBootstrap;
            bootstrapPolicySnapshot = snapshot;
          }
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
        if (bootstrapPolicySnapshot) {
          this.appendAudit(
            state,
            'POLICY_CONFIG_UPDATED',
            accountId,
            `version=${bootstrapPolicySnapshot.version} count=${bootstrapPolicySnapshot.policies.length} hash=${bootstrapPolicySnapshot.hash.slice(0, 16)}`,
            {
              ed25519Secret: identity.ed25519Secret,
              mlDsa87Secret: identity.mlDsa87Secret,
            },
          );
        }
        await this.storage.write(state);
        if (state.policyConfig) {
          this.observedBootstrapPolicyHashes.delete(state.vaultId);
          this.observedPolicyVaultIds.add(state.vaultId);
          this.loadedPolicyVaultId = state.vaultId;
          this.loadedPolicyFingerprint = `${state.vaultId}:${state.policyConfig.version}:${state.policyConfig.hash}`;
        }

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
   * Issues a single-use CSPRNG challenge internally bound to `(vaultId, challengeId, accountId, deviceId, expiresAt)`
   * without exposing `accountId` in the returned public `DeviceChallenge`.
   * Returns a synthetic unstored challenge with a fresh random `challengeId` for unknown usernames
   * to prevent username enumeration.
   */
  async issueDeviceChallenge(
    username: string,
    deviceId: string,
    ttlSeconds?: number,
  ): Promise<DeviceChallenge> {
    const safeDeviceId = normalizeDeviceId(deviceId);
    const normUser = normalizeUsername(username);
    const state = await this.storage.read();
    if (!state) {
      throw new HisnError('NOT_FOUND', 'الخزنة غير مهيّأة.');
    }
    const record = this.getAccountByUsername(state, normUser);
    if (!record) {
      return this.sessionEngine.issueDeviceChallenge(
        state.vaultId,
        uuidV4(),
        safeDeviceId,
        ttlSeconds,
        Math.floor(Date.now() / 1000),
        { persistInStore: false },
      );
    }
    return this.sessionEngine.issueDeviceChallenge(
      state.vaultId,
      record.id,
      safeDeviceId,
      ttlSeconds,
    );
  }

  /**
   * Enrolls a trusted device Ed25519 public key inside the account's encrypted payload.
   * Subsequent logins may present an Ed25519 `deviceProof` to bind `claims.deviceId` cryptographically.
   */
  async registerDevice(
    username: string,
    password: string,
    deviceId: string,
    deviceEd25519PublicBase64Url: string,
    totpCode?: string,
  ): Promise<{ deviceId: string }> {
    const safeDeviceId = normalizeDeviceId(deviceId);
    let pubBytes: Uint8Array;
    try {
      pubBytes = strictBase64UrlToBytes(deviceEd25519PublicBase64Url);
    } catch {
      throw new HisnError('INVALID_INPUT', 'ترميز مفتاح الجهاز العام (Ed25519) غير صالح أو غير قياسي.');
    }
    if (pubBytes.length !== CRYPTO_KEY_LENGTHS.ed25519Public) {
      throw new HisnError('INVALID_INPUT', 'طول مفتاح الجهاز العام (Ed25519) غير صالح.');
    }
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
      try {
        if (!unlocked.payload.trustedDevices) unlocked.payload.trustedDevices = {};
        const previousPublicKey = unlocked.payload.trustedDevices[safeDeviceId];
        const keyReplaced = previousPublicKey !== undefined && previousPublicKey !== deviceEd25519PublicBase64Url;
        if (keyReplaced && unlocked.record.tokenVersion >= Number.MAX_SAFE_INTEGER) {
          throw new HisnError('CAPACITY_EXCEEDED', 'وصل إصدار رموز الحساب إلى الحد الرقمي الآمن؛ لا يمكن تدوير جلسات الأجهزة بأمان.');
        }
        unlocked.payload.trustedDevices[safeDeviceId] = deviceEd25519PublicBase64Url;
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        if (keyReplaced) {
          // Replacing a trusted key invalidates every session previously authenticated as this device ID.
          unlocked.record.tokenVersion += 1;
        }
        unlocked.record.updatedAt = new Date().toISOString();
        this.appendAudit(
          state,
          'DEVICE_REGISTERED',
          unlocked.record.id,
          `device=${safeDeviceId} keyReplaced=${keyReplaced ? 1 : 0} tokenVersion=${unlocked.record.tokenVersion}`,
          {
            ed25519Secret: unlocked.edSecret,
            mlDsa87Secret: unlocked.pqSecret,
          },
        );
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
        if (!unlocked.payload.trustedDevices || !Object.hasOwn(unlocked.payload.trustedDevices, safeDeviceId)) {
          throw new HisnError('NOT_FOUND', 'الجهاز المطلوب إلغاؤه غير مسجّل لهذا الحساب.');
        }
        delete unlocked.payload.trustedDevices[safeDeviceId];
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        // Immediately invalidate ALL active sessions issued before device revocation
        // (including tokens carrying claims.deviceId === safeDeviceId).
        unlocked.record.tokenVersion += 1;
        unlocked.record.updatedAt = new Date().toISOString();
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
    return this.storage.withLock(() => this.verifyTokenUnlocked(token, requiredPermission, context));
  }

  /**
   * Verifies a session while the caller owns the storage transaction lock.
   * Keeping state read, policy synchronization, authorization, and approval consumption
   * inside one transaction prevents a concurrent vault replacement from validating a
   * token against one vault and returning a decision/data snapshot from another.
   */
  private async verifyTokenUnlocked(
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
    if (claims.tokenVersion !== record.tokenVersion) {
      throw new HisnError('TOKEN_INVALID', 'تم إبطال الجلسة بعد تغيير كلمة المرور أو الصلاحيات.');
    }

    // Verifies manifest signature, minManifestVersion, root pin, AND account grant / selfCert!
    this.assertAccountIdentityValid(state, record);

    if (!this.sessionEngine.verifyHybridSignatures(bodyB64, edSigB64, pqSigB64, record)) {
      throw new HisnError('TOKEN_INVALID', 'فشل التحقق من التوقيع الرقمي الهجين (Ed25519 + ML-DSA-87).');
    }

    // Always synchronize and verify persisted ABAC policies before evaluating session permissions
    this.assertPolicyConfigValid(state);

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
        if (!context?.ownerApproval) {
          throw new HisnError('APPROVAL_REQUIRED', decision.reason);
        }
        // The entire verification already runs under the storage lock. Re-check the
        // decision against this exact state before consuming the single-use approval.
        this.assertPolicyConfigValid(state);
        const recheck = this.permissionEngine.evaluate({
          accountId: record.id,
          username: record.username,
          role: record.role,
          permission: requiredPermission,
          resource: context?.resource,
          action: context?.action,
          deviceId: claims.deviceId,
          mfaAuthenticated: claims.mfa === true,
        });
        if (recheck.status !== 'PENDING_OWNER_APPROVAL') {
          if (recheck.status !== 'ALLOW') {
            throw new HisnError('FORBIDDEN', recheck.reason);
          }
        } else {
          this.permissionEngine.verifyAndConsumeOwnerApproval(
            state,
            context.ownerApproval,
            {
              requesterId: record.id,
              permission: requiredPermission,
              resource: context.resource,
              action: context.action,
            },
          );
          await this.storage.write(state);
        }
      } else if (decision.status !== 'ALLOW') {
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
    return this.storage.withLock(async () => {
      const verified = await this.verifyTokenUnlocked(token);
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
    });
  }

  /**
   * Returns active ABAC policies only to a caller with a verified session and `audit:read`.
   * Policy definitions can contain account identifiers, device identifiers, and resource metadata.
   */
  async listPolicies(sessionToken: string): Promise<AbacPolicy[]> {
    return this.listPoliciesAuthorized(sessionToken);
  }

  /**
   * Authenticated read of active ABAC policies (enforces `audit:read` on populated vaults).
   */
  async listPoliciesAuthorized(sessionToken: string): Promise<AbacPolicy[]> {
    return this.storage.withLock(async () => {
      const state = await this.storage.read();
      if (!state || (Object.keys(state.accounts).length === 0 && state.rootOwnerId === null)) {
        throw new HisnError('FORBIDDEN', 'قراءة سياسات ABAC تتطلب خزنة مهيّأة وجلسة موثقة تملك audit:read.');
      }
      this.syncPersistedPoliciesIfPresent(state);
      await this.assertAuthorizedRead(state, sessionToken, 'audit:read', 'vault:policies');
      return this.policy.listPolicies();
    });
  }

  /**
   * Persists the active (or provided) ABAC policy set inside the vault state with a
   * monotonic version, canonical SHA-512 hash, and MANDATORY hybrid root-owner signature.
   * Also serves as the authenticated bootstrap/repair path when `requirePolicyConfig: true`.
   * Logs a signed `POLICY_CONFIG_UPDATED` audit entry and updates the audit checkpoint.
   */
  async persistPolicies(
    ownerAuth: AuthorityCredentials,
    policies?: readonly AbacPolicy[],
  ): Promise<PolicyConfigSnapshot> {
    return this.storage.withLock(async () => {
      const state = await this.storage.read();
      const targetState = state ?? this.createInitialState();
      const owner = await this.authenticateAndUnlock(
        targetState,
        ownerAuth.username,
        ownerAuth.password,
        ownerAuth.totpCode,
        Date.now(),
        undefined,
        { allowMissingOrInvalidPolicy: true },
      );
      try {
        if (owner.record.id !== targetState.rootOwnerId || owner.record.role !== 'owner') {
          throw new HisnError('FORBIDDEN', 'حفظ وتوقيع سياسات ABAC يتطلب المالك الجذري للخزنة (owner).');
        }
        const auditEvidence = verifyLatestPolicyConfigAuditEvidence(targetState);
        if (!auditEvidence.valid) {
          throw new HisnError(
            'CRYPTO_INTEGRITY',
            auditEvidence.reason ?? 'لا يمكن إصلاح سياسات ABAC قبل التحقق من آخر حدث موقّع في سجل التدقيق.',
          );
        }
        if (targetState.policyConfig && !auditEvidence.exists) {
          throw new HisnError(
            'CRYPTO_INTEGRITY',
            'لقطة سياسات ABAC موجودة من دون حدث تحديث موقّع يمكن الاعتماد عليه؛ رُفض توليد إصدار جديد.',
          );
        }
        const previousVersion = auditEvidence.version ?? 0;
        if (previousVersion >= Number.MAX_SAFE_INTEGER) {
          throw new HisnError('CAPACITY_EXCEEDED', 'وصل إصدار سياسات ABAC إلى الحد الرقمي الآمن ولا يمكن زيادته.');
        }

        const nextList = policies !== undefined ? [...policies] : this.policy.listPolicies();
        const stagedEngine = new PolicyEngine();
        stagedEngine.replacePolicies(nextList);
        const nextVersion = previousVersion + 1;
        const base = stagedEngine.exportPolicySnapshot(nextVersion);
        const unsignedSnapshot: PolicyConfigSnapshot = {
          ...base,
          signerId: owner.record.id,
          ed25519Sig: '',
          mlDsa87Sig: '',
        };
        const sigs = hybridSign(
          canonicalPolicyConfigContent(unsignedSnapshot, targetState.vaultId),
          owner.edSecret,
          owner.pqSecret,
        );
        const snapshot: PolicyConfigSnapshot = {
          ...base,
          signerId: owner.record.id,
          ed25519Sig: bytesToBase64Url(sigs.ed25519Sig),
          mlDsa87Sig: bytesToBase64Url(sigs.mlDsa87Sig),
        };

        targetState.policyConfig = snapshot;
        this.appendAudit(
          targetState,
          'POLICY_CONFIG_UPDATED',
          owner.record.id,
          `version=${snapshot.version} count=${snapshot.policies.length} hash=${snapshot.hash}`,
          { ed25519Secret: owner.edSecret, mlDsa87Secret: owner.pqSecret },
        );
        await this.storage.write(targetState);
        this.policy.replacePolicies(snapshot.policies);
        this.observedPolicyVaultIds.add(targetState.vaultId);
        this.loadedPolicyVaultId = targetState.vaultId;
        this.loadedPolicyFingerprint = `${targetState.vaultId}:${snapshot.version}:${snapshot.hash}`;
        return JSON.parse(JSON.stringify(snapshot)) as PolicyConfigSnapshot;
      } finally {
        this.disposeUnlocked(owner);
      }
    });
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

  private async assertAuthorizedRead(
    state: VaultState | null,
    sessionToken: string | undefined,
    permission: 'accounts:read' | 'audit:read',
    resource: string,
  ): Promise<void> {
    if (!state || (Object.keys(state.accounts).length === 0 && state.rootOwnerId === null)) {
      return;
    }
    if (!sessionToken || typeof sessionToken !== 'string' || sessionToken.trim().length === 0) {
      throw new HisnError('FORBIDDEN', `قراءة (${resource}) تتطلب رمز جلسة صالح يملك صلاحية ${permission}.`);
    }
    // All callers of this helper hold the storage transaction lock.
    const verified = await this.verifyTokenUnlocked(sessionToken, permission, { resource, action: 'read' });
    if (!verified.valid) {
      throw new HisnError('FORBIDDEN', `صلاحية ${permission} مرفوضة.`);
    }
  }

  /**
   * Lists vault accounts (public metadata summaries, never secrets).
   * On populated vaults, strictly requires a verified session with `accounts:read` (`owner`/`admin`).
   */
  async listAccounts(sessionToken?: string): Promise<AccountSummary[]> {
    return this.storage.withLock(async () => {
      const state = await this.storage.read();
      if (!state) return [];
      await this.assertAuthorizedRead(state, sessionToken, 'accounts:read', 'vault:accounts');
      return Object.values(state.accounts)
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
        .map(toSummary);
    });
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
   * @deprecated Demo/test-only helper removed from the production `HisnPlatform` SDK surface.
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

  /**
   * Exports a redacted audit report.
   * On populated vaults, strictly requires a verified session with `audit:read` (`owner`/`admin`).
   */
  async exportAuditReport(
    externalCheckpoint?: SignedAuditCheckpoint,
    sessionToken?: string,
  ): Promise<AuditExportReport | null> {
    return this.storage.withLock(async () => {
      const state = await this.storage.read();
      if (!state) return null;
      await this.assertAuthorizedRead(state, sessionToken, 'audit:read', 'vault:audit');
      return buildAuditExportReport(state, externalCheckpoint);
    });
  }

  /**
   * @deprecated Prefer `getDiagnostics()` or `getSecurityHealthReport()`.
   * On populated vaults, strictly requires verified root-owner credentials to prevent leaking
   * account key-wrap metadata to unauthenticated callers.
   */
  async getStateSnapshot(ownerAuth?: AuthorityCredentials): Promise<VaultState> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      if (Object.keys(state.accounts).length > 0 || state.rootOwnerId !== null) {
        if (!ownerAuth) {
          throw new HisnError('FORBIDDEN', 'قراءة حالة الخزنة الخام تتطلب مصادقة المالك الجذري (ownerAuth).');
        }
        const owner = await this.authenticateAndUnlock(
          state,
          ownerAuth.username,
          ownerAuth.password,
          ownerAuth.totpCode,
          Date.now(),
        );
        try {
          if (owner.record.id !== state.rootOwnerId || owner.record.role !== 'owner') {
            throw new HisnError('FORBIDDEN', 'فقط المالك الجذري يمكنه قراءة حالة الخزنة الخام.');
          }
        } finally {
          this.disposeUnlocked(owner);
        }
      }
      return JSON.parse(JSON.stringify(state)) as VaultState;
    });
  }

  /**
   * Returns vault audit entries.
   * On populated vaults, strictly requires a verified session with `audit:read` (`owner`/`admin`).
   */
  async getAuditLog(sessionToken?: string): Promise<AuditEntry[]> {
    return this.storage.withLock(async () => {
      const state = await this.storage.read();
      if (!state) return [];
      await this.assertAuthorizedRead(state, sessionToken, 'audit:read', 'vault:audit');
      return [...state.auditLog];
    });
  }

  async getAuditCheckpoint(): Promise<SignedAuditCheckpoint | null> {
    const state = await this.storage.read();
    return state?.auditCheckpoint ? { ...state.auditCheckpoint } : null;
  }

  /**
   * Explicitly signs a new `AUDIT_CHECKPOINT_CREATED` entry and updates `auditCheckpoint`
   * so any unanchored tail entries (e.g. failed logins, exports, unsigned seals) are anchored.
   */
  async createAuditCheckpoint(signerAuth: AuthorityCredentials): Promise<SignedAuditCheckpoint> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const signer = await this.authenticateAndUnlock(
        state,
        signerAuth.username,
        signerAuth.password,
        signerAuth.totpCode,
        Date.now(),
      );
      try {
        if (signer.record.id !== state.rootOwnerId && signer.record.role !== 'owner' && signer.record.role !== 'admin') {
          throw new HisnError('FORBIDDEN', 'إنشاء نقطة تثبيت جديدة لسجل التدقيق يتطلب صلاحية owner أو admin.');
        }
        this.appendAudit(
          state,
          'AUDIT_CHECKPOINT_CREATED',
          signer.record.id,
          `prevLen=${state.auditLog.length}`,
          { ed25519Secret: signer.edSecret, mlDsa87Secret: signer.pqSecret },
        );
        const cp = createSignedAuditCheckpoint(state, signer.record.id, {
          ed25519Secret: signer.edSecret,
          mlDsa87Secret: signer.pqSecret,
        });
        await this.storage.write(state);
        return { ...cp };
      } finally {
        this.disposeUnlocked(signer);
      }
    });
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
          anchored: false,
          latestCheckpointIndex: null,
          unanchoredTailCount: 0,
          warnings: [],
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
    const policyCheck = this.verifyPolicyConfigInternal(state);
    return this.integrityEngine.verify(state, manifest, pin, externalCheckpoint, policyCheck);
  }

  async setSecret(
    username: string,
    password: string,
    key: string,
    value: string,
    totpCode?: string,
    options?: VaultOperationOptions,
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
    options?: VaultOperationOptions,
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

  /**
   * Reads a single secret isolated by its real resource identifier (`secret:${key}`).
   * Never returns unrelated secrets and never trusts caller-supplied resource/action overrides.
   */
  async getSecret(
    username: string,
    password: string,
    key: string,
    totpCode?: string,
    options?: VaultOperationOptions,
  ): Promise<string | null> {
    const safeKey = assertSafeKey(key, 'اسم المفتاح');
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
    options?: VaultOperationOptions,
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
        // Fail closed unless EVERY individual secret key receives an explicit ALLOW decision.
        // Single-use owner approval tokens are NEVER reused across multiple keys.
        const sortedKeys = Object.keys(unlocked.payload.secrets).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
        for (const secretKey of sortedKeys) {
          const perKeyDecision = this.permissionEngine.evaluate({
            accountId: unlocked.record.id,
            username: unlocked.record.username,
            role: unlocked.record.role,
            permission: 'vault:read',
            resource: `secret:${secretKey}`,
            action: 'read',
            deviceId: unlocked.verifiedDeviceId,
            mfaAuthenticated: unlocked.mfaVerified,
          });
          if (!perKeyDecision.allowed || perKeyDecision.status !== 'ALLOW') {
            if (perKeyDecision.status === 'PENDING_OWNER_APPROVAL') {
              throw new HisnError('APPROVAL_REQUIRED', perKeyDecision.reason);
            }
            throw new HisnError('FORBIDDEN', perKeyDecision.reason);
          }
        }
        await this.storage.write(state);
        return { ...unlocked.payload.secrets };
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async sealForAccount(
    recipientUsername: string,
    plaintextMessage: string,
    options?: { version?: 1 | 2; senderAuth?: AuthorityCredentials },
  ): Promise<SealedMessageBundle> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const normRecipient = normalizeUsername(recipientUsername);
      const recipient = this.getAccountByUsername(state, normRecipient);
      if (!recipient) {
        throw new HisnError('NOT_FOUND', 'الحساب المستقبِل غير موجود.');
      }
      // Verify recipient's encryption public keys (manifest OR selfCert) BEFORE sealing!
      this.assertAccountIdentityValid(state, recipient);

      if (options?.senderAuth) {
        const sender = await this.authenticateAndUnlock(
          state,
          options.senderAuth.username,
          options.senderAuth.password,
          options.senderAuth.totpCode,
          Date.now(),
        );
        try {
          const bundle = this.vaultEngine.sealForRecipientV2(recipient, plaintextMessage, {
            id: sender.record.id,
            username: sender.record.username,
            ed25519Secret: sender.edSecret,
            mlDsa87Secret: sender.pqSecret,
          });
          this.appendAudit(
            state,
            'PQ_MESSAGE_SEALED',
            sender.record.id,
            `recipient=${recipient.username} mode=signed schema=hisn-pq-sealed/v2`,
            { ed25519Secret: sender.edSecret, mlDsa87Secret: sender.pqSecret },
          );
          await this.storage.write(state);
          return bundle;
        } finally {
          this.disposeUnlocked(sender);
        }
      }

      // Default to transcript-bound `hisn-pq-sealed/v2`; v1 remains opt-in for legacy compatibility.
      const useV1 = options?.version === 1;
      const bundle = useV1
        ? this.vaultEngine.sealForRecipient(recipient, plaintextMessage)
        : this.vaultEngine.sealForRecipientV2(recipient, plaintextMessage);
      // Do NOT attribute unsigned sealing to the recipient as actorId!
      this.appendAudit(
        state,
        'PQ_MESSAGE_SEALED',
        null,
        `recipient=${recipient.username} mode=unsigned schema=${bundle.schema}`,
      );
      await this.storage.write(state);
      return bundle;
    });
  }

  async unsealMessageWithMetadata(
    username: string,
    password: string,
    bundle: SealedMessageBundle,
    totpCode?: string,
    options?: VaultOperationOptions,
  ): Promise<UnsealResult> {
    if (!bundle || (bundle.schema !== 'hisn-pq-sealed/v1' && bundle.schema !== 'hisn-pq-sealed/v2')) {
      throw new HisnError('CRYPTO_INTEGRITY', 'صيغة الرسالة المختومة غير صالحة.');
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
          resource: 'vault:sealed',
          action: 'unseal',
          ownerApproval: options?.ownerApproval,
        });
        const result = this.vaultEngine.unsealWithMetadata(
          unlocked.record,
          unlocked.payload,
          bundle,
          (senderId) => getKnownSigningKeys(state, senderId),
        );
        this.appendAudit(
          state,
          'PQ_MESSAGE_UNSEALED',
          unlocked.record.id,
          `recipient=${unlocked.record.username} schema=${result.schema} senderVerified=${result.senderVerified ? 1 : 0}${result.senderUsername ? ` sender=${result.senderUsername}` : ''}`,
          {
            ed25519Secret: unlocked.edSecret,
            mlDsa87Secret: unlocked.pqSecret,
          },
        );
        await this.storage.write(state);
        return result;
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  async unsealMessage(
    username: string,
    password: string,
    bundle: SealedMessageBundle,
    totpCode?: string,
    options?: VaultOperationOptions,
  ): Promise<string> {
    const res = await this.unsealMessageWithMetadata(username, password, bundle, totpCode, options);
    return res.message;
  }

  /**
   * Two-step TOTP enrollment (Step 1): generates and stores a pending encrypted secret
   * without enabling MFA yet, preventing lockouts if the user never saves it to an authenticator app.
   */
  async beginTotpEnrollment(
    username: string,
    password: string,
    currentTotpCode?: string,
  ): Promise<{ secret: string; otpAuthUri: string }> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const unlocked = await this.authenticateAndUnlock(state, username, password, currentTotpCode, Date.now());
      try {
        const secret = generateTotpSecret();
        unlocked.payload.pendingTotpSecret = secret;
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        unlocked.record.updatedAt = new Date().toISOString();
        await this.storage.write(state);
        return { secret, otpAuthUri: buildOtpAuthUri(secret, unlocked.record.username) };
      } finally {
        this.disposeUnlocked(unlocked);
      }
    });
  }

  /**
   * Two-step TOTP enrollment (Step 2): verifies a live 6-digit code against the encrypted
   * pending secret before activating TOTP and invalidating prior password-only sessions.
   */
  async confirmTotpEnrollment(
    username: string,
    password: string,
    confirmationCode: string,
    currentTotpCode?: string,
  ): Promise<{ totpEnabled: true }> {
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      const nowMs = Date.now();
      const unlocked = await this.authenticateAndUnlock(state, username, password, currentTotpCode, nowMs);
      try {
        const pending = unlocked.payload.pendingTotpSecret;
        if (!pending) {
          throw new HisnError('INVALID_INPUT', 'لا يوجد إعداد TOTP معلّق لهذا الحساب. ابدأ التسجيل أولاً.');
        }
        const check = verifyTotpCode(pending, confirmationCode, -1, nowMs);
        if (!check.valid || check.matchedStep < 0) {
          throw new HisnError('TOTP_INVALID', 'رمز تأكيد TOTP غير صحيح. تأكد من مزامنة الساعة وإدخال الرمز الجديد.');
        }
        unlocked.payload.totpSecret = pending;
        unlocked.payload.pendingTotpSecret = null;
        unlocked.payload.totpLastStepUsed = check.matchedStep;
        unlocked.record.encryptedPayload = this.encryptPayload(
          unlocked.dek,
          unlocked.payload,
          unlocked.record.id,
          unlocked.record.encryptedPayload.suite,
        );
        unlocked.record.totp = { enabled: true, lastStepUsed: -1 };
        unlocked.record.tokenVersion += 1;
        unlocked.record.updatedAt = new Date(nowMs).toISOString();
        this.appendAudit(state, 'TOTP_ENABLED', unlocked.record.id, `username=${unlocked.record.username} confirmed=1 tokenVersion=${unlocked.record.tokenVersion}`, {
          ed25519Secret: unlocked.edSecret,
          mlDsa87Secret: unlocked.pqSecret,
        });
        await this.storage.write(state);
        return { totpEnabled: true };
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
        // Invalidate prior MFA-verified sessions immediately after disabling MFA
        unlocked.record.tokenVersion += 1;
        unlocked.record.updatedAt = new Date().toISOString();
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
        this.appendAudit(state, 'PASSWORD_CHANGED', unlocked.record.id, `username=${unlocked.record.username}`, {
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
        this.appendAudit(state, 'ACCOUNT_RECOVERED', record.id, `username=${record.username}`, {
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
    if (typeof newRole !== 'string' || !VALID_ROLES.has(newRole)) {
      throw new HisnError('INVALID_INPUT', 'الدور المطلوب غير صالح. الأدوار المدعومة: owner, admin, member, viewer.');
    }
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
          `target=${normTarget} role=${newRole} v=${state.manifest.version}`,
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

  async exportBackup(
    passphrase: string,
    profile: KdfProfileId = 'standard',
    ownerAuth?: AuthorityCredentials,
    options?: { allowWeakPassphrase?: boolean },
  ): Promise<BackupBundle> {
    if (typeof passphrase !== 'string' || passphrase.length < 10) {
      throw new HisnError('WEAK_PASSWORD', 'عبارة مرور النسخة الاحتياطية يجب أن لا تقل عن 10 أحرف.');
    }
    if (!options?.allowWeakPassphrase) {
      const assessment = assessPassword(passphrase, 12);
      if (!assessment.acceptable) {
        throw new HisnError(
          'WEAK_PASSWORD',
          `عبارة مرور النسخة الاحتياطية ضعيفة: ${assessment.issues.join(' ')}`,
        );
      }
    }
    const kdf = KDF_PROFILES[profile];
    if (!kdf) {
      throw new HisnError('INVALID_INPUT', 'ملف قوة Argon2id للنسخة الاحتياطية غير صالح.');
    }
    return this.storage.withLock(async () => {
      const state = await this.ensureStateUnlocked();
      let actingOwner: UnlockedAccount | null = null;
      if (Object.keys(state.accounts).length > 0 || state.rootOwnerId !== null) {
        if (!ownerAuth) {
          throw new HisnError(
            'FORBIDDEN',
            'تصدير كامل الخزنة يتطلب مصادقة المالك الجذري (ownerAuth).',
          );
        }
        actingOwner = await this.authenticateAndUnlock(
          state,
          ownerAuth.username,
          ownerAuth.password,
          ownerAuth.totpCode,
          Date.now(),
        );
        if (actingOwner.record.id !== state.rootOwnerId || actingOwner.record.role !== 'owner') {
          this.disposeUnlocked(actingOwner);
          throw new HisnError('FORBIDDEN', 'فقط المالك الجذري يمكنه تصدير نسخة احتياطية كاملة للخزنة.');
        }
      }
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
          actingOwner ? actingOwner.record.id : null,
          `profile=${profile} accounts=${Object.keys(state.accounts).length}`,
          actingOwner
            ? { ed25519Secret: actingOwner.edSecret, mlDsa87Secret: actingOwner.pqSecret }
            : undefined,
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
        this.disposeUnlocked(actingOwner);
        zeroize(salt, plaintext, derived.aesSivKey, derived.xchachaKey, derived.authVerifier);
      }
    });
  }

  async importBackup(
    bundle: BackupBundle,
    passphrase: string,
    ownerAuth?: AuthorityCredentials,
    optionsOrExternalCheckpoint?: SignedAuditCheckpoint | BackupImportOptions,
  ): Promise<VaultState> {
    validateBackupBundleSchema(bundle);

    const importOpts: BackupImportOptions =
      optionsOrExternalCheckpoint && 'headHash' in optionsOrExternalCheckpoint
        ? { externalCheckpoint: optionsOrExternalCheckpoint }
        : (optionsOrExternalCheckpoint ?? {});

    if (
      importOpts.minManifestVersion !== undefined &&
      (typeof importOpts.minManifestVersion !== 'number' ||
        !Number.isSafeInteger(importOpts.minManifestVersion) ||
        importOpts.minManifestVersion < 1)
    ) {
      throw new HisnError(
        'INVALID_INPUT',
        'قيمة minManifestVersion في خيارات الاستعادة غير صالحة (يجب أن تكون عدداً صحيحاً موجباً >= 1).',
      );
    }

    return this.storage.withLock(async () => {
      const existing = await this.storage.read();
      let actingOwner: UnlockedAccount | null = null;
      // Match exportBackup() and wipeVault(): a retained rootOwnerId means this is not an unowned empty vault.
      if (
        existing &&
        (Object.keys(existing.accounts).length > 0 || existing.rootOwnerId !== null)
      ) {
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
        );
        if (actingOwner.record.id !== existing.rootOwnerId || actingOwner.record.role !== 'owner') {
          this.disposeUnlocked(actingOwner);
          throw new HisnError('FORBIDDEN', 'فقط المالك الجذري للخزنة الحالية يمكنه استبدالها بنسخة احتياطية.');
        }
      }

      const actualIntegrity = sha512Base64Url(utf8ToBytes(bundle.envelope.ct));
      if (!constantTimeEqual(utf8ToBytes(actualIntegrity), utf8ToBytes(bundle.integritySha512))) {
        this.disposeUnlocked(actingOwner);
        throw new HisnError('CRYPTO_INTEGRITY', 'فشل فحص سلامة SHA-512 للنسخة الاحتياطية (قد تكون معدّلة).');
      }

      try {
        assertValidKdfParams(bundle.kdf);
      } catch (err) {
        this.disposeUnlocked(actingOwner);
        throw err;
      }

      const salt = strictBase64UrlToBytes(bundle.kdf.salt);
      const derived = await derivePasswordKeys(passphrase, salt, bundle.kdf, `backup:${bundle.vaultId}`);
      let plaintext: Uint8Array | null = null;
      let restoredToWrite: VaultState;
      try {
        plaintext = decryptEnvelope(bundle.envelope, derived, `backup:${bundle.vaultId}`);
        const restored: unknown = JSON.parse(bytesToUtf8(plaintext));
        validateVaultStateSchema(restored);
        if (restored.vaultId !== bundle.vaultId) {
          throw new HisnError('CRYPTO_INTEGRITY', 'عدم تطابق معرّف الخزنة (vaultId) بين غلاف النسخة الاحتياطية ومحتواها.');
        }

        // Enforce optional external root pin and minimum manifest version BEFORE replacing storage
        const effectiveRootPin = importOpts.expectedRootFingerprint ?? this.expectedRootFingerprint;
        let pin: { rootFp: string | null; pinnedMatch: boolean | null };
        if (!restored.rootOwnerPublicKeys) {
          pin = effectiveRootPin ? { rootFp: null, pinnedMatch: false } : { rootFp: null, pinnedMatch: null };
        } else {
          const rootFp = rootOwnerFingerprint(restored.rootOwnerPublicKeys.ed25519, restored.rootOwnerPublicKeys.mlDsa87);
          pin = effectiveRootPin
            ? { rootFp, pinnedMatch: constantTimeEqual(utf8ToBytes(rootFp), utf8ToBytes(effectiveRootPin)) }
            : { rootFp, pinnedMatch: null };
        }

        const effectiveMinManifestVersion =
          importOpts.minManifestVersion !== undefined && this.minManifestVersion !== null
            ? Math.max(importOpts.minManifestVersion, this.minManifestVersion)
            : (importOpts.minManifestVersion ?? this.minManifestVersion);

        let manifestCheck = this.verifyManifestInternal(restored);
        if (pin.pinnedMatch === false) {
          manifestCheck = {
            valid: false,
            reason: 'بصمة المالك الجذري للنسخة الاحتياطية لا تطابق البصمة المثبتة (expectedRootFingerprint).',
          };
        } else if (
          manifestCheck.valid &&
          effectiveMinManifestVersion !== null &&
          restored.manifest &&
          restored.manifest.version < effectiveMinManifestVersion
        ) {
          manifestCheck = {
            valid: false,
            reason: `إصدار المانيفست في النسخة الاحتياطية (${restored.manifest.version}) أقدم من الحد الأدنى المثبت (${effectiveMinManifestVersion}) — تم كشف محاولة إرجاع (rollback).`,
          };
        }

        const policyCheck = this.verifyPolicyConfigInternal(restored);
        // Full integrity verification: manifest + externalCheckpoint + root pin + policyConfig + audit chain + revocation consistency
        const integrity = this.integrityEngine.verify(
          restored,
          manifestCheck,
          pin,
          importOpts.externalCheckpoint,
          policyCheck,
        );
        if (!integrity.valid) {
          throw new HisnError(
            'CRYPTO_INTEGRITY',
            `النسخة الاحتياطية تفشل فحص النزاهة الشامل: ${integrity.issues.join(' | ')}`,
          );
        }

        const restoredActing = actingOwner
          ? this.getAccountById(restored, actingOwner.record.id)
          : null;
        const canSignInRestored = Boolean(
          actingOwner &&
            restoredActing &&
            restoredActing.publicKeys.ed25519 === actingOwner.record.publicKeys.ed25519 &&
            restoredActing.publicKeys.mlDsa87 === actingOwner.record.publicKeys.mlDsa87,
        );
        this.appendAudit(
          restored,
          'BACKUP_IMPORTED',
          canSignInRestored ? actingOwner!.record.id : null,
          `sourceVault=${bundle.vaultId}${!canSignInRestored && actingOwner ? ` importedBy=${actingOwner.record.id}` : ''}`,
          canSignInRestored && actingOwner
            ? { ed25519Secret: actingOwner.edSecret, mlDsa87Secret: actingOwner.pqSecret }
            : undefined,
        );
        restoredToWrite = restored;
      } catch (err) {
        if (err instanceof HisnError) throw err;
        throw new HisnError('BACKUP_INVALID', 'عبارة المرور غير صحيحة أو النسخة الاحتياطية تالفة.');
      } finally {
        this.disposeUnlocked(actingOwner);
        zeroize(salt, plaintext, derived.aesSivKey, derived.xchachaKey, derived.authVerifier);
      }
      await this.storage.write(restoredToWrite);
      this.resetPolicyState(true);
      this.activePolicyVaultId = restoredToWrite.vaultId;
      if (restoredToWrite.policyConfig) {
        this.policy.replacePolicies(restoredToWrite.policyConfig.policies);
        this.observedPolicyVaultIds.add(restoredToWrite.vaultId);
        this.loadedPolicyVaultId = restoredToWrite.vaultId;
        this.loadedPolicyFingerprint = `${restoredToWrite.vaultId}:${restoredToWrite.policyConfig.version}:${restoredToWrite.policyConfig.hash}`;
      } else if (restoredToWrite.policyBootstrap) {
        this.policy.replacePolicies(restoredToWrite.policyBootstrap.policies);
        this.observedBootstrapPolicyHashes.set(restoredToWrite.vaultId, restoredToWrite.policyBootstrap.hash);
        this.loadedPolicyVaultId = restoredToWrite.vaultId;
        this.loadedPolicyFingerprint = `${restoredToWrite.vaultId}:bootstrap:${restoredToWrite.policyBootstrap.hash}`;
      } else {
        this.resetPolicyState(true);
      }
      return restoredToWrite;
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
      this.resetPolicyState(true);
    });
  }
}
