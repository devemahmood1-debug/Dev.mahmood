/**
 * @license
 * SPDX-License-Identifier: MIT
 */

import {
  KDF_PROFILES,
  assessPassword,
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
  sha512Base64Url,
  utf8ToBytes,
  uuidV4,
  verifyTotpCode,
  zeroize,
} from './crypto.ts';
import {
  AccountPrivatePayload,
  AccountRecord,
  AccountRole,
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
  Permission,
  ROLE_PERMISSIONS,
  RecoveryWrapRecord,
  RegisterResult,
  SealedMessageBundle,
  SessionClaims,
  StorageAdapter,
  VaultState,
  VerifiedSession,
} from './types.ts';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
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
}

export interface RegisterInput {
  username: string;
  password: string;
  displayName?: string;
  role?: AccountRole;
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

function canonicalAuditContent(entry: Omit<AuditEntry, 'hash' | 'ed25519Sig' | 'mlDsa87Sig'>): Uint8Array {
  return utf8ToBytes(
    JSON.stringify([entry.index, entry.timestamp, entry.type, entry.actorId ?? '', entry.detail, entry.prevHash]),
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

function pruneRevokedTokens(state: VaultState, nowSec: number): void {
  for (const [jti, exp] of Object.entries(state.revokedTokenIds)) {
    if (exp <= nowSec) {
      delete state.revokedTokenIds[jti];
    }
  }
}

export class HisnCore {
  private readonly storage: StorageAdapter;
  private readonly defaultKdfProfile: KdfProfileId;
  private readonly defaultCipherSuite: CipherSuiteId;
  private readonly minPasswordLength: number;

  constructor(options: HisnCoreOptions) {
    this.storage = options.storage;
    this.defaultKdfProfile = options.defaultKdfProfile ?? 'standard';
    this.defaultCipherSuite = options.defaultCipherSuite ?? 'cascade-aes256gcmsiv-xchacha20poly1305';
    this.minPasswordLength = options.minPasswordLength ?? 12;
  }

  async isInitialized(): Promise<boolean> {
    return (await this.storage.read()) !== null;
  }

  async init(options?: { kdfProfile?: KdfProfileId; cipherSuite?: CipherSuiteId }): Promise<VaultState> {
    const existing = await this.storage.read();
    if (existing) {
      return existing;
    }
    const now = new Date().toISOString();
    const state: VaultState = {
      schema: 'hisn-vault/v1',
      vaultId: uuidV4(),
      createdAt: now,
      updatedAt: now,
      defaultKdfProfile: options?.kdfProfile ?? this.defaultKdfProfile,
      defaultCipherSuite: options?.cipherSuite ?? this.defaultCipherSuite,
      dummySalt: bytesToBase64Url(randomBytes(32)),
      accounts: {},
      revokedTokenIds: {},
      auditLog: [],
    };
    this.appendAudit(state, 'VAULT_INIT', null, `vault=${state.vaultId} suite=${state.defaultCipherSuite}`);
    await this.storage.write(state);
    return state;
  }

  private async requireState(): Promise<VaultState> {
    const existing = await this.storage.read();
    if (existing) return existing;
    return this.init();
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

  private appendAudit(
    state: VaultState,
    type: AuditEventType,
    actorId: string | null,
    detail: string,
    signer?: { ed25519Secret: Uint8Array; mlDsa87Secret: Uint8Array },
  ): AuditEntry {
    const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
    const base = {
      index: state.auditLog.length,
      timestamp: new Date().toISOString(),
      type,
      actorId,
      detail: detail.slice(0, 256),
      prevHash: prev ? prev.hash : 'GENESIS',
    };
    const hash = sha512Base64Url(canonicalAuditContent(base));
    const entry: AuditEntry = { ...base, hash };

    if (signer) {
      const sigs = hybridSign(utf8ToBytes(hash), signer.ed25519Secret, signer.mlDsa87Secret);
      entry.ed25519Sig = bytesToBase64Url(sigs.ed25519Sig);
      entry.mlDsa87Sig = bytesToBase64Url(sigs.mlDsa87Sig);
    }

    state.auditLog.push(entry);
    state.updatedAt = base.timestamp;
    return entry;
  }

  private async buildPasswordWrap(
    dek: Uint8Array,
    password: string,
    accountId: string,
    profileId: KdfProfileId,
    suite: CipherSuiteId,
  ): Promise<KeyWrapRecord> {
    const kdf = KDF_PROFILES[profileId];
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

  private decryptPayload(dek: Uint8Array, record: AccountRecord): AccountPrivatePayload {
    const subkeys = deriveDekSubkeys(dek, record.id);
    let raw: Uint8Array | null = null;
    try {
      raw = decryptEnvelope(record.encryptedPayload, subkeys, payloadAad(record.id));
      return JSON.parse(bytesToUtf8(raw)) as AccountPrivatePayload;
    } finally {
      zeroize(subkeys.aesSivKey, subkeys.xchachaKey, raw);
    }
  }

  private async unwrapDekWithPassword(record: AccountRecord, password: string): Promise<Uint8Array | null> {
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

  private issueToken(
    state: VaultState,
    record: AccountRecord,
    payload: AccountPrivatePayload,
    ttlSeconds: number = DEFAULT_TOKEN_TTL_SECONDS,
  ): { token: string; claims: SessionClaims } {
    const nowSec = Math.floor(Date.now() / 1000);
    const safeTtl = Math.min(Math.max(60, Math.floor(ttlSeconds)), 86400 * 7);
    const claims: SessionClaims = {
      v: 1,
      iss: state.vaultId,
      jti: uuidV4(),
      sub: record.id,
      username: record.username,
      role: record.role,
      permissions: [...ROLE_PERMISSIONS[record.role]],
      tokenVersion: record.tokenVersion,
      iat: nowSec,
      exp: nowSec + safeTtl,
    };
    const bodyB64 = bytesToBase64Url(utf8ToBytes(JSON.stringify(claims)));
    const signingInput = utf8ToBytes(`hisn1.${bodyB64}`);
    const edSecret = base64UrlToBytes(payload.ed25519SecretKey);
    const pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
    try {
      const sigs = hybridSign(signingInput, edSecret, pqSecret);
      const token = `hisn1.${bodyB64}.${bytesToBase64Url(sigs.ed25519Sig)}.${bytesToBase64Url(sigs.mlDsa87Sig)}`;
      return { token, claims };
    } finally {
      zeroize(edSecret, pqSecret);
    }
  }

  async register(input: RegisterInput): Promise<RegisterResult> {
    const state = await this.requireState();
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

    const displayName = (input.displayName ?? username).normalize('NFC').trim().slice(0, 80) || username;
    const isFirstAccount = Object.keys(state.accounts).length === 0;
    const role: AccountRole = input.role ?? (isFirstAccount ? 'owner' : 'member');
    const kdfProfile = input.kdfProfile ?? state.defaultKdfProfile;
    const cipherSuite = input.cipherSuite ?? state.defaultCipherSuite;

    const accountId = uuidV4();
    const now = new Date().toISOString();
    const dek = randomBytes(32);
    const identity = generateHybridIdentityKeys();
    const recovery = generateRecoveryKey();

    try {
      const payload: AccountPrivatePayload = {
        displayName,
        ed25519SecretKey: bytesToBase64Url(identity.ed25519Secret),
        mlDsa87SecretKey: bytesToBase64Url(identity.mlDsa87Secret),
        x25519SecretKey: bytesToBase64Url(identity.x25519Secret),
        mlKem1024SecretKey: bytesToBase64Url(identity.mlKem1024Secret),
        totpSecret: null,
        secrets: {},
        notes: '',
      };

      const passwordWrap = await this.buildPasswordWrap(dek, input.password, accountId, kdfProfile, cipherSuite);
      const recoveryWrap = this.buildRecoveryWrap(dek, recovery.rawBytes, accountId, cipherSuite);
      const encryptedPayload = this.encryptPayload(dek, payload, accountId, cipherSuite);

      const record: AccountRecord = {
        id: accountId,
        username,
        displayName,
        role,
        createdAt: now,
        updatedAt: now,
        publicKeys: {
          ed25519: bytesToBase64Url(identity.ed25519Public),
          mlDsa87: bytesToBase64Url(identity.mlDsa87Public),
          x25519: bytesToBase64Url(identity.x25519Public),
          mlKem1024: bytesToBase64Url(identity.mlKem1024Public),
        },
        passwordWrap,
        recoveryWrap,
        encryptedPayload,
        failedAttempts: 0,
        lockedUntil: null,
        totp: { enabled: false, lastStepUsed: -1 },
        tokenVersion: 1,
      };

      state.accounts[username] = record;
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
      };
    } finally {
      zeroize(
        dek,
        recovery.rawBytes,
        identity.ed25519Secret,
        identity.mlDsa87Secret,
        identity.x25519Secret,
        identity.mlKem1024Secret,
      );
    }
  }

  async login(input: LoginInput): Promise<LoginResult> {
    const state = await this.requireState();
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    pruneRevokedTokens(state, nowSec);

    let username: string;
    try {
      username = normalizeUsername(input.username);
    } catch {
      const dummy = await derivePasswordKeys(
        input.password ?? '',
        base64UrlToBytes(state.dummySalt),
        KDF_PROFILES[state.defaultKdfProfile],
        'dummy',
      );
      zeroize(dummy.aesSivKey, dummy.xchachaKey, dummy.authVerifier);
      throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
    }

    const record = this.getAccountByUsername(state, username);

    // Anti-enumeration: run dummy Argon2id when account does not exist
    if (!record) {
      const dummy = await derivePasswordKeys(
        input.password ?? '',
        base64UrlToBytes(state.dummySalt),
        KDF_PROFILES[state.defaultKdfProfile],
        'dummy',
      );
      zeroize(dummy.aesSivKey, dummy.xchachaKey, dummy.authVerifier);
      this.appendAudit(state, 'LOGIN_FAILED', null, `unknown_account_attempt`);
      await this.storage.write(state);
      throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
    }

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

    const dek = await this.unwrapDekWithPassword(record, input.password ?? '');
    if (!dek) {
      record.failedAttempts += 1;
      if (record.failedAttempts >= MAX_FAILED_BEFORE_LOCK) {
        const exp = Math.min(record.failedAttempts - MAX_FAILED_BEFORE_LOCK, 7);
        const lockSec = Math.min(BASE_LOCK_SECONDS * 2 ** exp, MAX_LOCK_SECONDS);
        record.lockedUntil = new Date(nowMs + lockSec * 1000).toISOString();
        this.appendAudit(state, 'LOGIN_LOCKED', record.id, `failures=${record.failedAttempts} lock=${lockSec}s`);
      } else {
        this.appendAudit(state, 'LOGIN_FAILED', record.id, `failures=${record.failedAttempts}`);
      }
      record.updatedAt = new Date(nowMs).toISOString();
      await this.storage.write(state);
      throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
    }

    let edSecret: Uint8Array | null = null;
    let pqSecret: Uint8Array | null = null;
    try {
      const payload = this.decryptPayload(dek, record);

      if (record.totp.enabled && payload.totpSecret) {
        if (!input.totpCode || !input.totpCode.trim()) {
          throw new HisnError('TOTP_REQUIRED', 'يرجى إدخال رمز التحقق الثنائي (TOTP) المكون من 6 أرقام.');
        }
        const check = verifyTotpCode(payload.totpSecret, input.totpCode, record.totp.lastStepUsed, nowMs);
        if (!check.valid) {
          record.failedAttempts += 1;
          this.appendAudit(state, 'LOGIN_FAILED', record.id, 'invalid_or_replayed_totp');
          await this.storage.write(state);
          throw new HisnError('TOTP_INVALID', 'رمز التحقق الثنائي غير صحيح أو سبق استخدامه.');
        }
        record.totp.lastStepUsed = check.matchedStep;
      }

      record.failedAttempts = 0;
      record.lockedUntil = null;
      record.updatedAt = new Date(nowMs).toISOString();

      edSecret = base64UrlToBytes(payload.ed25519SecretKey);
      pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
      this.appendAudit(state, 'LOGIN_SUCCESS', record.id, `username=${record.username}`, {
        ed25519Secret: edSecret,
        mlDsa87Secret: pqSecret,
      });
      await this.storage.write(state);

      const { token, claims } = this.issueToken(state, record, payload, input.ttlSeconds);
      return {
        account: toSummary(record),
        sessionToken: token,
        claims,
      };
    } finally {
      zeroize(dek, edSecret, pqSecret);
    }
  }

  async verifyToken(token: string, requiredPermission?: Permission): Promise<VerifiedSession> {
    const state = await this.requireState();
    if (typeof token !== 'string') {
      throw new HisnError('TOKEN_INVALID', 'رمز الجلسة غير صالح.');
    }
    const parts = token.trim().split('.');
    if (parts.length !== 4 || parts[0] !== 'hisn1') {
      throw new HisnError('TOKEN_INVALID', 'صيغة رمز الجلسة غير صالحة.');
    }
    const [, bodyB64, edSigB64, pqSigB64] = parts;

    let claims: SessionClaims;
    try {
      claims = JSON.parse(bytesToUtf8(base64UrlToBytes(bodyB64))) as SessionClaims;
    } catch {
      throw new HisnError('TOKEN_INVALID', 'محتوى رمز الجلسة تالف.');
    }

    if (!claims || claims.v !== 1 || claims.iss !== state.vaultId) {
      throw new HisnError('TOKEN_INVALID', 'رمز الجلسة لا يخص هذه الخزنة.');
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (claims.exp <= nowSec || claims.iat > nowSec + 60) {
      throw new HisnError('TOKEN_INVALID', 'انتهت صلاحية رمز الجلسة.');
    }

    if (Object.hasOwn(state.revokedTokenIds, claims.jti)) {
      throw new HisnError('TOKEN_INVALID', 'تم إلغاء رمز الجلسة هذا.');
    }

    const record = this.getAccountById(state, claims.sub);
    if (!record) {
      throw new HisnError('TOKEN_INVALID', 'الحساب المرتبط برمز الجلسة غير موجود.');
    }
    if (claims.tokenVersion !== record.tokenVersion) {
      throw new HisnError('TOKEN_INVALID', 'تم إبطال الجلسة بعد تغيير كلمة المرور أو الصلاحيات.');
    }

    const signingInput = utf8ToBytes(`hisn1.${bodyB64}`);
    const verified = hybridVerify(
      signingInput,
      base64UrlToBytes(edSigB64),
      base64UrlToBytes(pqSigB64),
      base64UrlToBytes(record.publicKeys.ed25519),
      base64UrlToBytes(record.publicKeys.mlDsa87),
    );

    if (!verified.ed25519 || !verified.mlDsa87) {
      throw new HisnError('TOKEN_INVALID', 'فشل التحقق من التوقيع الرقمي الهجين (Ed25519 + ML-DSA-87).');
    }

    const currentPermissions = ROLE_PERMISSIONS[record.role];
    if (requiredPermission && !currentPermissions.includes(requiredPermission)) {
      throw new HisnError('FORBIDDEN', 'لا يملك هذا الحساب الصلاحية المطلوبة.');
    }

    return {
      valid: true,
      claims: { ...claims, role: record.role, permissions: [...currentPermissions] },
      account: toSummary(record),
      signaturesVerified: { ed25519: true, mlDsa87: true },
    };
  }

  async revokeToken(token: string): Promise<void> {
    const state = await this.requireState();
    const parts = token.trim().split('.');
    if (parts.length !== 4 || parts[0] !== 'hisn1') {
      throw new HisnError('TOKEN_INVALID', 'رمز الجلسة غير صالح.');
    }
    const claims = JSON.parse(bytesToUtf8(base64UrlToBytes(parts[1]))) as SessionClaims;
    state.revokedTokenIds[claims.jti] = claims.exp;
    this.appendAudit(state, 'TOKEN_REVOKED', claims.sub, `jti=${claims.jti.slice(0, 8)}`);
    await this.storage.write(state);
  }

  async listAccounts(): Promise<AccountSummary[]> {
    const state = await this.requireState();
    return Object.values(state.accounts)
      .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
      .map(toSummary);
  }

  async getVaultSummary() {
    const state = await this.requireState();
    return {
      vaultId: state.vaultId,
      schema: state.schema,
      createdAt: state.createdAt,
      updatedAt: state.updatedAt,
      defaultKdfProfile: state.defaultKdfProfile,
      defaultCipherSuite: state.defaultCipherSuite,
      accountCount: Object.keys(state.accounts).length,
      auditCount: state.auditLog.length,
      revokedTokenCount: Object.keys(state.revokedTokenIds).length,
    };
  }

  async getStateSnapshot(): Promise<VaultState> {
    return this.requireState();
  }

  async getAuditLog(): Promise<AuditEntry[]> {
    const state = await this.requireState();
    return [...state.auditLog];
  }

  async setSecret(username: string, password: string, key: string, value: string): Promise<void> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const safeKey = assertSafeKey(key, 'اسم المفتاح');
    if (safeKey.length > MAX_SECRET_KEY_LEN || typeof value !== 'string' || value.length > MAX_SECRET_VAL_LEN) {
      throw new HisnError('INVALID_INPUT', 'حجم المفتاح أو القيمة يتجاوز الحد المسموح.');
    }
    const record = this.getAccountByUsername(state, normUser);
    if (!record) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    const dek = await this.unwrapDekWithPassword(record, password);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    let edSecret: Uint8Array | null = null;
    let pqSecret: Uint8Array | null = null;
    try {
      const payload = this.decryptPayload(dek, record);
      payload.secrets[safeKey] = value;
      record.encryptedPayload = this.encryptPayload(dek, payload, record.id, record.encryptedPayload.suite);
      record.updatedAt = new Date().toISOString();
      edSecret = base64UrlToBytes(payload.ed25519SecretKey);
      pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
      this.appendAudit(state, 'SECRET_UPDATED', record.id, `key=${safeKey}`, {
        ed25519Secret: edSecret,
        mlDsa87Secret: pqSecret,
      });
      await this.storage.write(state);
    } finally {
      zeroize(dek, edSecret, pqSecret);
    }
  }

  async deleteSecret(username: string, password: string, key: string): Promise<void> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const safeKey = assertSafeKey(key, 'اسم المفتاح');
    const record = this.getAccountByUsername(state, normUser);
    if (!record) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    const dek = await this.unwrapDekWithPassword(record, password);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    let edSecret: Uint8Array | null = null;
    let pqSecret: Uint8Array | null = null;
    try {
      const payload = this.decryptPayload(dek, record);
      if (Object.hasOwn(payload.secrets, safeKey)) {
        delete payload.secrets[safeKey];
      }
      record.encryptedPayload = this.encryptPayload(dek, payload, record.id, record.encryptedPayload.suite);
      record.updatedAt = new Date().toISOString();
      edSecret = base64UrlToBytes(payload.ed25519SecretKey);
      pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
      this.appendAudit(state, 'SECRET_DELETED', record.id, `key=${safeKey}`, {
        ed25519Secret: edSecret,
        mlDsa87Secret: pqSecret,
      });
      await this.storage.write(state);
    } finally {
      zeroize(dek, edSecret, pqSecret);
    }
  }

  async getSecrets(username: string, password: string): Promise<Record<string, string>> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const record = this.getAccountByUsername(state, normUser);
    if (!record) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    const dek = await this.unwrapDekWithPassword(record, password);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    try {
      const payload = this.decryptPayload(dek, record);
      return { ...payload.secrets };
    } finally {
      zeroize(dek);
    }
  }

  /**
   * Zero-knowledge account-to-account post-quantum sealing (X25519 + ML-KEM-1024).
   */
  async sealForAccount(recipientUsername: string, plaintextMessage: string): Promise<SealedMessageBundle> {
    const state = await this.requireState();
    const normRecipient = normalizeUsername(recipientUsername);
    const recipient = this.getAccountByUsername(state, normRecipient);
    if (!recipient) {
      throw new HisnError('NOT_FOUND', 'الحساب المستقبِل غير موجود.');
    }
    const enc = hybridKemEncapsulate(
      base64UrlToBytes(recipient.publicKeys.x25519),
      base64UrlToBytes(recipient.publicKeys.mlKem1024),
    );
    const msgBytes = utf8ToBytes(plaintextMessage);
    try {
      const envelope = encryptEnvelope(
        msgBytes,
        enc.keys,
        `pq-seal:${recipient.id}`,
        'cascade-aes256gcmsiv-xchacha20poly1305',
      );
      const bundle: SealedMessageBundle = {
        schema: 'hisn-pq-sealed/v1',
        recipientUsername: recipient.username,
        recipientId: recipient.id,
        ephemeralX25519Public: bytesToBase64Url(enc.ephemeralX25519Public),
        mlKem1024Ciphertext: bytesToBase64Url(enc.mlKem1024Ciphertext),
        envelope,
        createdAt: new Date().toISOString(),
      };
      this.appendAudit(state, 'PQ_MESSAGE_SEALED', recipient.id, `recipient=${recipient.username}`);
      await this.storage.write(state);
      return bundle;
    } finally {
      zeroize(enc.keys.aesSivKey, enc.keys.xchachaKey, msgBytes);
    }
  }

  async unsealMessage(username: string, password: string, bundle: SealedMessageBundle): Promise<string> {
    if (!bundle || bundle.schema !== 'hisn-pq-sealed/v1') {
      throw new HisnError('CRYPTO_INTEGRITY', 'صيغة الرسالة المختومة غير صالحة.');
    }
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const record = this.getAccountByUsername(state, normUser);
    if (!record || record.id !== bundle.recipientId) {
      throw new HisnError('AUTH_FAILED', 'هذه الرسالة ليست مشفرة لهذا الحساب.');
    }

    const dek = await this.unwrapDekWithPassword(record, password);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    let xSecret: Uint8Array | null = null;
    let pqSecret: Uint8Array | null = null;
    let plainBytes: Uint8Array | null = null;
    let derived: { aesSivKey: Uint8Array; xchachaKey: Uint8Array } | null = null;
    try {
      const payload = this.decryptPayload(dek, record);
      xSecret = base64UrlToBytes(payload.x25519SecretKey);
      pqSecret = base64UrlToBytes(payload.mlKem1024SecretKey);
      derived = hybridKemDecapsulate(
        base64UrlToBytes(bundle.ephemeralX25519Public),
        base64UrlToBytes(bundle.mlKem1024Ciphertext),
        xSecret,
        pqSecret,
      );
      plainBytes = decryptEnvelope(bundle.envelope, derived, `pq-seal:${record.id}`);
      const text = bytesToUtf8(plainBytes);
      this.appendAudit(state, 'PQ_MESSAGE_UNSEALED', record.id, `recipient=${record.username}`);
      await this.storage.write(state);
      return text;
    } finally {
      zeroize(dek, xSecret, pqSecret, plainBytes, derived?.aesSivKey, derived?.xchachaKey);
    }
  }

  async enableTotp(username: string, password: string): Promise<{ secret: string; otpAuthUri: string }> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const record = this.getAccountByUsername(state, normUser);
    if (!record) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    const dek = await this.unwrapDekWithPassword(record, password);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    let edSecret: Uint8Array | null = null;
    let pqSecret: Uint8Array | null = null;
    try {
      const payload = this.decryptPayload(dek, record);
      const secret = generateTotpSecret();
      payload.totpSecret = secret;
      record.encryptedPayload = this.encryptPayload(dek, payload, record.id, record.encryptedPayload.suite);
      record.totp = { enabled: true, lastStepUsed: -1 };
      record.updatedAt = new Date().toISOString();
      edSecret = base64UrlToBytes(payload.ed25519SecretKey);
      pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
      this.appendAudit(state, 'TOTP_ENABLED', record.id, `username=${record.username}`, {
        ed25519Secret: edSecret,
        mlDsa87Secret: pqSecret,
      });
      await this.storage.write(state);
      return { secret, otpAuthUri: buildOtpAuthUri(secret, record.username) };
    } finally {
      zeroize(dek, edSecret, pqSecret);
    }
  }

  async disableTotp(username: string, password: string): Promise<void> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const record = this.getAccountByUsername(state, normUser);
    if (!record) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    const dek = await this.unwrapDekWithPassword(record, password);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    try {
      const payload = this.decryptPayload(dek, record);
      payload.totpSecret = null;
      record.encryptedPayload = this.encryptPayload(dek, payload, record.id, record.encryptedPayload.suite);
      record.totp = { enabled: false, lastStepUsed: -1 };
      record.updatedAt = new Date().toISOString();
      this.appendAudit(state, 'TOTP_DISABLED', record.id, `username=${record.username}`);
      await this.storage.write(state);
    } finally {
      zeroize(dek);
    }
  }

  /**
   * Instant password change via DEK re-wrapping (zero re-encryption of stored records).
   */
  async changePassword(username: string, oldPassword: string, newPassword: string, allowWeak = false): Promise<void> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const record = this.getAccountByUsername(state, normUser);
    if (!record) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    if (!allowWeak) {
      const check = assessPassword(newPassword, this.minPasswordLength);
      if (!check.acceptable) {
        throw new HisnError('WEAK_PASSWORD', check.issues[0] ?? 'كلمة المرور الجديدة ضعيفة.');
      }
    }

    const dek = await this.unwrapDekWithPassword(record, oldPassword);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    let edSecret: Uint8Array | null = null;
    let pqSecret: Uint8Array | null = null;
    try {
      const payload = this.decryptPayload(dek, record);
      record.passwordWrap = await this.buildPasswordWrap(
        dek,
        newPassword,
        record.id,
        record.passwordWrap.kdf.profile,
        record.encryptedPayload.suite,
      );
      record.tokenVersion += 1;
      record.failedAttempts = 0;
      record.lockedUntil = null;
      record.updatedAt = new Date().toISOString();
      edSecret = base64UrlToBytes(payload.ed25519SecretKey);
      pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
      this.appendAudit(state, 'PASSWORD_CHANGED', record.id, `username=${record.username}`, {
        ed25519Secret: edSecret,
        mlDsa87Secret: pqSecret,
      });
      await this.storage.write(state);
    } finally {
      zeroize(dek, edSecret, pqSecret);
    }
  }

  /**
   * Zero-knowledge recovery using the 256-bit recovery key (rotates recovery key on use).
   */
  async recoverAccount(
    username: string,
    recoveryKeyFormatted: string,
    newPassword: string,
    allowWeak = false,
  ): Promise<{ newRecoveryKey: string }> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const record = this.getAccountByUsername(state, normUser);
    if (!record) {
      throw new HisnError('RECOVERY_FAILED', 'فشل استرداد الحساب. تحقق من اسم المستخدم ومفتاح الاسترداد.');
    }

    if (!allowWeak) {
      const check = assessPassword(newPassword, this.minPasswordLength);
      if (!check.acceptable) {
        throw new HisnError('WEAK_PASSWORD', check.issues[0] ?? 'كلمة المرور الجديدة ضعيفة.');
      }
    }

    const rawRecovery = parseRecoveryKey(recoveryKeyFormatted);
    const salt = base64UrlToBytes(record.recoveryWrap.salt);
    const derived = expandDomainKeys(rawRecovery, salt, `recovery:${record.id}`);
    let dek: Uint8Array | null = null;
    const nextRecovery = generateRecoveryKey();

    try {
      const expected = base64UrlToBytes(record.recoveryWrap.verifier);
      if (!constantTimeEqual(derived.authVerifier, expected)) {
        throw new HisnError('RECOVERY_FAILED', 'مفتاح الاسترداد غير صحيح لهذا الحساب.');
      }
      dek = decryptEnvelope(record.recoveryWrap.wrappedDek, derived, dekWrapAad(record.id, 'recovery'));
      record.passwordWrap = await this.buildPasswordWrap(
        dek,
        newPassword,
        record.id,
        record.passwordWrap.kdf.profile,
        record.encryptedPayload.suite,
      );
      record.recoveryWrap = this.buildRecoveryWrap(dek, nextRecovery.rawBytes, record.id, record.encryptedPayload.suite);
      record.tokenVersion += 1;
      record.failedAttempts = 0;
      record.lockedUntil = null;
      record.updatedAt = new Date().toISOString();
      this.appendAudit(state, 'ACCOUNT_RECOVERED', record.id, `username=${record.username}`);
      await this.storage.write(state);
      return { newRecoveryKey: nextRecovery.formatted };
    } finally {
      zeroize(rawRecovery, salt, derived.aesSivKey, derived.xchachaKey, derived.authVerifier, dek, nextRecovery.rawBytes);
    }
  }

  async setRole(adminToken: string, targetUsername: string, newRole: AccountRole): Promise<AccountSummary> {
    const session = await this.verifyToken(adminToken, 'accounts:admin');
    const state = await this.requireState();
    const normTarget = normalizeUsername(targetUsername);
    const record = this.getAccountByUsername(state, normTarget);
    if (!record) {
      throw new HisnError('NOT_FOUND', 'الحساب المطلوب غير موجود.');
    }
    record.role = newRole;
    record.tokenVersion += 1;
    record.updatedAt = new Date().toISOString();
    this.appendAudit(state, 'ROLE_CHANGED', session.account.id, `target=${normTarget} role=${newRole}`);
    await this.storage.write(state);
    return toSummary(record);
  }

  async deleteAccount(username: string, password: string): Promise<void> {
    const state = await this.requireState();
    const normUser = normalizeUsername(username);
    const record = this.getAccountByUsername(state, normUser);
    if (!record) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');

    const dek = await this.unwrapDekWithPassword(record, password);
    if (!dek) throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
    zeroize(dek);

    const id = record.id;
    delete state.accounts[normUser];
    this.appendAudit(state, 'ACCOUNT_DELETED', id, `username=${normUser}`);
    await this.storage.write(state);
  }

  async exportBackup(passphrase: string, profile: KdfProfileId = 'standard'): Promise<BackupBundle> {
    if (typeof passphrase !== 'string' || passphrase.length < 10) {
      throw new HisnError('WEAK_PASSWORD', 'عبارة مرور النسخة الاحتياطية يجب أن لا تقل عن 10 أحرف.');
    }
    const state = await this.requireState();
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
      this.appendAudit(state, 'BACKUP_EXPORTED', null, `profile=${profile} accounts=${Object.keys(state.accounts).length}`);
      await this.storage.write(state);
      return {
        schema: 'hisn-backup/v1',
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
  }

  async importBackup(bundle: BackupBundle, passphrase: string): Promise<VaultState> {
    if (!bundle || bundle.schema !== 'hisn-backup/v1' || !bundle.envelope) {
      throw new HisnError('BACKUP_INVALID', 'ملف النسخة الاحتياطية غير صالح.');
    }
    const actualIntegrity = sha512Base64Url(utf8ToBytes(bundle.envelope.ct));
    if (!constantTimeEqual(utf8ToBytes(actualIntegrity), utf8ToBytes(bundle.integritySha512))) {
      throw new HisnError('CRYPTO_INTEGRITY', 'فشل فحص سلامة SHA-512 للنسخة الاحتياطية (قد تكون معدّلة).');
    }

    const salt = base64UrlToBytes(bundle.kdf.salt);
    const derived = await derivePasswordKeys(passphrase, salt, bundle.kdf, `backup:${bundle.vaultId}`);
    let plaintext: Uint8Array | null = null;
    try {
      plaintext = decryptEnvelope(bundle.envelope, derived, `backup:${bundle.vaultId}`);
      const restored = JSON.parse(bytesToUtf8(plaintext)) as VaultState;
      if (!restored || restored.schema !== 'hisn-vault/v1') {
        throw new HisnError('BACKUP_INVALID', 'بنية الخزنة داخل النسخة الاحتياطية غير صالحة.');
      }
      this.appendAudit(restored, 'BACKUP_IMPORTED', null, `sourceVault=${bundle.vaultId}`);
      await this.storage.write(restored);
      return restored;
    } catch (err) {
      if (err instanceof HisnError) throw err;
      throw new HisnError('BACKUP_INVALID', 'عبارة المرور غير صحيحة أو النسخة الاحتياطية تالفة.');
    } finally {
      zeroize(salt, plaintext, derived.aesSivKey, derived.xchachaKey, derived.authVerifier);
    }
  }

  async verifyAuditLog(): Promise<AuditVerificationResult> {
    const state = await this.requireState();
    let expectedPrev = 'GENESIS';
    let signedEntries = 0;

    for (let i = 0; i < state.auditLog.length; i++) {
      const entry = state.auditLog[i];
      if (entry.index !== i || entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: state.auditLog.length,
          signedEntries,
          brokenAtIndex: i,
          reason: `انقطاع سلسلة الهاش عند السجل رقم ${i}.`,
        };
      }
      const recomputed = sha512Base64Url(
        canonicalAuditContent({
          index: entry.index,
          timestamp: entry.timestamp,
          type: entry.type,
          actorId: entry.actorId,
          detail: entry.detail,
          prevHash: entry.prevHash,
        }),
      );
      if (!constantTimeEqual(utf8ToBytes(recomputed), utf8ToBytes(entry.hash))) {
        return {
          valid: false,
          totalEntries: state.auditLog.length,
          signedEntries,
          brokenAtIndex: i,
          reason: `تم تعديل محتوى السجل رقم ${i} (عدم تطابق SHA-512).`,
        };
      }
      if (entry.ed25519Sig && entry.mlDsa87Sig && entry.actorId) {
        const actor = this.getAccountById(state, entry.actorId);
        if (actor) {
          const check = hybridVerify(
            utf8ToBytes(entry.hash),
            base64UrlToBytes(entry.ed25519Sig),
            base64UrlToBytes(entry.mlDsa87Sig),
            base64UrlToBytes(actor.publicKeys.ed25519),
            base64UrlToBytes(actor.publicKeys.mlDsa87),
          );
          if (!check.ed25519 || !check.mlDsa87) {
            return {
              valid: false,
              totalEntries: state.auditLog.length,
              signedEntries,
              brokenAtIndex: i,
              reason: `توقيع هجين غير صالح (Ed25519 + ML-DSA-87) عند السجل رقم ${i}.`,
            };
          }
          signedEntries += 1;
        }
      }
      expectedPrev = entry.hash;
    }

    return {
      valid: true,
      totalEntries: state.auditLog.length,
      signedEntries,
      brokenAtIndex: null,
      reason: null,
    };
  }

  async wipeVault(): Promise<void> {
    await this.storage.clear();
  }
}
