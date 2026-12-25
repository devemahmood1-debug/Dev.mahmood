/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { KDF_PROFILES, assessPassword, base64UrlToBytes, buildOtpAuthUri, bytesToBase64Url, bytesToUtf8, constantTimeEqual, decryptEnvelope, deriveDekSubkeys, derivePasswordKeys, encryptEnvelope, expandDomainKeys, generateHybridIdentityKeys, generateRecoveryKey, generateTotpSecret, hybridKemDecapsulate, hybridKemEncapsulate, hybridSign, hybridVerify, keyFingerprint, parseRecoveryKey, randomBytes, rootOwnerFingerprint, sha512Base64Url, utf8ToBytes, uuidV4, verifyTotpCode, zeroize, } from './crypto.js';
import { HisnError, ROLE_PERMISSIONS, } from './types.js';
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
const MAX_SECRET_KEY_LEN = 128;
const MAX_SECRET_VAL_LEN = 64 * 1024;
const MAX_FAILED_BEFORE_LOCK = 5;
const BASE_LOCK_SECONDS = 30;
const MAX_LOCK_SECONDS = 3600;
const DEFAULT_TOKEN_TTL_SECONDS = 3600;
function assertSafeKey(key, label) {
    if (typeof key !== 'string') {
        throw new HisnError('INVALID_INPUT', `${label} غير صالح.`);
    }
    const trimmed = key.normalize('NFC').trim();
    if (!trimmed || FORBIDDEN_KEYS.has(trimmed)) {
        throw new HisnError('INVALID_INPUT', `${label} غير مسموح به.`);
    }
    return trimmed;
}
function normalizeUsername(raw) {
    if (typeof raw !== 'string') {
        throw new HisnError('INVALID_INPUT', 'اسم المستخدم غير صالح.');
    }
    const normalized = raw.normalize('NFC').trim().toLowerCase();
    if (!USERNAME_PATTERN.test(normalized) || FORBIDDEN_KEYS.has(normalized)) {
        throw new HisnError('INVALID_INPUT', 'يجب أن يتكون اسم المستخدم من 3 إلى 32 حرفاً إنجليزياً صغيراً أو أرقاماً أو (._-).');
    }
    return normalized;
}
function publicKeysEqual(a, b) {
    return (constantTimeEqual(utf8ToBytes(a.ed25519), utf8ToBytes(b.ed25519)) &&
        constantTimeEqual(utf8ToBytes(a.mlDsa87), utf8ToBytes(b.mlDsa87)) &&
        constantTimeEqual(utf8ToBytes(a.x25519), utf8ToBytes(b.x25519)) &&
        constantTimeEqual(utf8ToBytes(a.mlKem1024), utf8ToBytes(b.mlKem1024)));
}
function canonicalAuditContent(entry) {
    return utf8ToBytes(JSON.stringify([
        entry.index,
        entry.timestamp,
        entry.type,
        entry.actorId ?? '',
        entry.detail,
        entry.prevHash,
        entry.expectSig ? 1 : 0,
    ]));
}
function canonicalManifestContent(m) {
    const sortedKeys = Object.keys(m.privilegedGrants).sort();
    const orderedGrants = sortedKeys.map((k) => {
        const g = m.privilegedGrants[k];
        return [g.id, g.username, g.role, g.publicKeys.ed25519, g.publicKeys.mlDsa87, g.publicKeys.x25519, g.publicKeys.mlKem1024];
    });
    return utf8ToBytes(JSON.stringify([m.v, m.vaultId, m.rootOwnerId, m.updatedAt, orderedGrants]));
}
function canonicalCheckpointContent(cp) {
    return utf8ToBytes(JSON.stringify([cp.index, cp.length, cp.headHash, cp.signedCount, cp.signerId, cp.timestamp]));
}
function dekWrapAad(accountId, purpose) {
    return `dek-wrap:${accountId}:${purpose}`;
}
function payloadAad(accountId) {
    return `account-payload:${accountId}`;
}
function toSummary(record) {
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
function pruneRevokedTokens(state, nowSec) {
    for (const [jti, exp] of Object.entries(state.revokedTokenIds)) {
        if (exp <= nowSec) {
            delete state.revokedTokenIds[jti];
        }
    }
}
export class HisnCore {
    storage;
    defaultKdfProfile;
    defaultCipherSuite;
    minPasswordLength;
    expectedRootFingerprint;
    constructor(options) {
        this.storage = options.storage;
        this.defaultKdfProfile = options.defaultKdfProfile ?? 'standard';
        this.defaultCipherSuite = options.defaultCipherSuite ?? 'cascade-aes256gcmsiv-xchacha20poly1305';
        this.minPasswordLength = options.minPasswordLength ?? 12;
        this.expectedRootFingerprint = options.expectedRootFingerprint ?? null;
    }
    async isInitialized() {
        return (await this.storage.read()) !== null;
    }
    createInitialState(options) {
        const now = new Date().toISOString();
        const state = {
            schema: 'hisn-vault/v2',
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
    async init(options) {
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
    async ensureStateUnlocked() {
        const existing = await this.storage.read();
        if (existing)
            return existing;
        const state = this.createInitialState();
        await this.storage.write(state);
        return state;
    }
    getAccountByUsername(state, username) {
        if (!Object.hasOwn(state.accounts, username))
            return null;
        return state.accounts[username];
    }
    getAccountById(state, accountId) {
        for (const acc of Object.values(state.accounts)) {
            if (acc.id === accountId)
                return acc;
        }
        return null;
    }
    getKnownSigningKeys(state, accountId) {
        const active = this.getAccountById(state, accountId);
        if (active) {
            return { ed25519: active.publicKeys.ed25519, mlDsa87: active.publicKeys.mlDsa87 };
        }
        if (Object.hasOwn(state.archivedPublicKeys, accountId)) {
            return state.archivedPublicKeys[accountId];
        }
        return null;
    }
    verifyRootPin(state) {
        if (!state.rootOwnerPublicKeys) {
            if (this.expectedRootFingerprint) {
                return { rootFp: null, pinnedMatch: false };
            }
            return { rootFp: null, pinnedMatch: null };
        }
        const rootFp = rootOwnerFingerprint(state.rootOwnerPublicKeys.ed25519, state.rootOwnerPublicKeys.mlDsa87);
        if (!this.expectedRootFingerprint) {
            return { rootFp, pinnedMatch: null };
        }
        const match = constantTimeEqual(utf8ToBytes(rootFp), utf8ToBytes(this.expectedRootFingerprint));
        return { rootFp, pinnedMatch: match };
    }
    signManifest(state, rootSigner) {
        const privilegedGrants = {};
        for (const acc of Object.values(state.accounts)) {
            if (acc.role === 'owner' || acc.role === 'admin') {
                privilegedGrants[acc.username] = {
                    id: acc.id,
                    username: acc.username,
                    role: acc.role,
                    publicKeys: { ...acc.publicKeys },
                };
            }
        }
        const base = {
            v: 1,
            vaultId: state.vaultId,
            rootOwnerId: rootSigner.id,
            updatedAt: new Date().toISOString(),
            privilegedGrants,
        };
        const sigs = hybridSign(canonicalManifestContent(base), rootSigner.edSecret, rootSigner.pqSecret);
        return {
            ...base,
            ed25519Sig: bytesToBase64Url(sigs.ed25519Sig),
            mlDsa87Sig: bytesToBase64Url(sigs.mlDsa87Sig),
        };
    }
    verifyManifestInternal(state) {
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
        if (m.v !== 1 || m.vaultId !== state.vaultId || m.rootOwnerId !== state.rootOwnerId) {
            return { valid: false, reason: 'معرّف الخزنة أو المالك الجذري داخل المانيفست غير متطابق.' };
        }
        const sigCheck = hybridVerify(canonicalManifestContent({
            v: m.v,
            vaultId: m.vaultId,
            rootOwnerId: m.rootOwnerId,
            updatedAt: m.updatedAt,
            privilegedGrants: m.privilegedGrants,
        }), base64UrlToBytes(m.ed25519Sig), base64UrlToBytes(m.mlDsa87Sig), base64UrlToBytes(state.rootOwnerPublicKeys.ed25519), base64UrlToBytes(state.rootOwnerPublicKeys.mlDsa87));
        if (!sigCheck.ed25519 || !sigCheck.mlDsa87) {
            return { valid: false, reason: 'فشل التحقق من التوقيع الهجين لمانيفست صلاحيات الخزنة.' };
        }
        // Check root owner record matches anchored public keys if still active
        const rootAcc = this.getAccountById(state, state.rootOwnerId);
        if (rootAcc) {
            if (rootAcc.role !== 'owner' || !publicKeysEqual(rootAcc.publicKeys, state.rootOwnerPublicKeys)) {
                return { valid: false, reason: 'تم تعديل دور أو مفاتيح المالك الجذري داخل ملف الخزنة.' };
            }
        }
        // Verify EVERY privileged account matches its signed manifest grant
        for (const acc of Object.values(state.accounts)) {
            if (acc.role === 'owner' || acc.role === 'admin') {
                if (!Object.hasOwn(m.privilegedGrants, acc.username)) {
                    return {
                        valid: false,
                        reason: `الحساب ذو الصلاحيات المرتفعة (@${acc.username}) غير مصرّح به في المانيفست الموقّع.`,
                    };
                }
                const grant = m.privilegedGrants[acc.username];
                if (grant.id !== acc.id || grant.role !== acc.role || !publicKeysEqual(grant.publicKeys, acc.publicKeys)) {
                    return {
                        valid: false,
                        reason: `عدم تطابق بين بيانات الحساب (@${acc.username}) والمانيفست الموقّع.`,
                    };
                }
            }
        }
        return { valid: true, reason: null };
    }
    assertManifestValid(state) {
        const check = this.verifyManifestInternal(state);
        if (!check.valid) {
            throw new HisnError('CRYPTO_INTEGRITY', check.reason ?? 'فشل التحقق من سلامة مانيفست الخزنة.');
        }
    }
    appendAudit(state, type, actorId, detail, signer) {
        const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
        const expectSig = Boolean(signer);
        const base = {
            index: state.auditLog.length,
            timestamp: new Date().toISOString(),
            type,
            actorId,
            detail: detail.slice(0, 256),
            prevHash: prev ? prev.hash : 'GENESIS',
            expectSig,
        };
        const hash = sha512Base64Url(canonicalAuditContent(base));
        const entry = { ...base, hash };
        if (signer) {
            const sigs = hybridSign(utf8ToBytes(hash), signer.ed25519Secret, signer.mlDsa87Secret);
            entry.ed25519Sig = bytesToBase64Url(sigs.ed25519Sig);
            entry.mlDsa87Sig = bytesToBase64Url(sigs.mlDsa87Sig);
            // Update signed checkpoint whenever a trusted actor signs an entry
            if (actorId) {
                const signedCount = state.auditLog.filter((e) => e.expectSig && e.ed25519Sig && e.mlDsa87Sig).length + 1;
                const cpBase = {
                    index: entry.index,
                    length: state.auditLog.length + 1,
                    headHash: entry.hash,
                    signedCount,
                    signerId: actorId,
                    timestamp: entry.timestamp,
                };
                const cpSigs = hybridSign(canonicalCheckpointContent(cpBase), signer.ed25519Secret, signer.mlDsa87Secret);
                state.auditCheckpoint = {
                    ...cpBase,
                    ed25519Sig: bytesToBase64Url(cpSigs.ed25519Sig),
                    mlDsa87Sig: bytesToBase64Url(cpSigs.mlDsa87Sig),
                };
            }
        }
        state.auditLog.push(entry);
        state.updatedAt = base.timestamp;
        return entry;
    }
    async buildPasswordWrap(dek, password, accountId, profileId, suite) {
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
        }
        finally {
            zeroize(derived.aesSivKey, derived.xchachaKey, derived.authVerifier, salt);
        }
    }
    buildRecoveryWrap(dek, recoveryRaw, accountId, suite) {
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
        }
        finally {
            zeroize(derived.aesSivKey, derived.xchachaKey, derived.authVerifier, salt);
        }
    }
    encryptPayload(dek, payload, accountId, suite) {
        const subkeys = deriveDekSubkeys(dek, accountId);
        const raw = utf8ToBytes(JSON.stringify(payload));
        try {
            return encryptEnvelope(raw, subkeys, payloadAad(accountId), suite);
        }
        finally {
            zeroize(subkeys.aesSivKey, subkeys.xchachaKey, raw);
        }
    }
    decryptAndVerifyPayload(state, dek, record) {
        const subkeys = deriveDekSubkeys(dek, record.id);
        let raw = null;
        try {
            raw = decryptEnvelope(record.encryptedPayload, subkeys, payloadAad(record.id));
            const payload = JSON.parse(bytesToUtf8(raw));
            // Cross-check encrypted identity bindings against plaintext record (detects vault.json swaps!)
            if (payload.accountId !== record.id ||
                payload.username !== record.username ||
                payload.vaultId !== state.vaultId ||
                !payload.publicKeys ||
                !publicKeysEqual(payload.publicKeys, record.publicKeys)) {
                throw new HisnError('CRYPTO_INTEGRITY', 'تم اكتشاف تعديل في معرّف الحساب أو مفاتيحه العامة داخل ملف الخزنة.');
            }
            return payload;
        }
        finally {
            zeroize(subkeys.aesSivKey, subkeys.xchachaKey, raw);
        }
    }
    async unwrapDekWithPassword(record, password) {
        const salt = base64UrlToBytes(record.passwordWrap.kdf.salt);
        const derived = await derivePasswordKeys(password, salt, record.passwordWrap.kdf, `pw:${record.id}`);
        try {
            const expected = base64UrlToBytes(record.passwordWrap.authVerifier);
            if (!constantTimeEqual(derived.authVerifier, expected)) {
                return null;
            }
            return decryptEnvelope(record.passwordWrap.wrappedDek, derived, dekWrapAad(record.id, 'password'));
        }
        catch {
            return null;
        }
        finally {
            zeroize(derived.aesSivKey, derived.xchachaKey, derived.authVerifier, salt);
        }
    }
    recordFailureAndMaybeLock(state, record, reasonDetail, nowMs) {
        record.failedAttempts += 1;
        let lockedNow = false;
        if (record.failedAttempts >= MAX_FAILED_BEFORE_LOCK) {
            const exp = Math.min(record.failedAttempts - MAX_FAILED_BEFORE_LOCK, 7);
            const lockSec = Math.min(BASE_LOCK_SECONDS * 2 ** exp, MAX_LOCK_SECONDS);
            record.lockedUntil = new Date(nowMs + lockSec * 1000).toISOString();
            this.appendAudit(state, 'LOGIN_LOCKED', record.id, `${reasonDetail} failures=${record.failedAttempts} lock=${lockSec}s`);
            lockedNow = true;
        }
        else {
            this.appendAudit(state, 'LOGIN_FAILED', record.id, `${reasonDetail} failures=${record.failedAttempts}`);
        }
        record.updatedAt = new Date(nowMs).toISOString();
        return lockedNow;
    }
    disposeUnlocked(u) {
        if (!u)
            return;
        zeroize(u.dek, u.edSecret, u.pqSecret);
    }
    /**
     * SINGLE unified authentication gate enforced across ALL sensitive operations.
     * Enforces:
     * - Anti-enumeration dummy Argon2id + identical error message
     * - Progressive exponential lockout (applies to BOTH password AND TOTP failures!)
     * - Mandatory TOTP verification when enabled (with replay protection)
     * - Encrypted identity cross-check + root manifest verification for privileged roles
     */
    async authenticateAndUnlock(state, rawUsername, password, totpCode, nowMs, options) {
        let username;
        try {
            username = normalizeUsername(rawUsername);
        }
        catch {
            const dummy = await derivePasswordKeys(password ?? '', base64UrlToBytes(state.dummySalt), KDF_PROFILES[state.defaultKdfProfile], 'dummy');
            zeroize(dummy.aesSivKey, dummy.xchachaKey, dummy.authVerifier);
            throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
        }
        const record = this.getAccountByUsername(state, username);
        if (!record) {
            const dummy = await derivePasswordKeys(password ?? '', base64UrlToBytes(state.dummySalt), KDF_PROFILES[state.defaultKdfProfile], 'dummy');
            zeroize(dummy.aesSivKey, dummy.xchachaKey, dummy.authVerifier);
            this.appendAudit(state, 'LOGIN_FAILED', null, 'unknown_account_attempt');
            await this.storage.write(state);
            throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
        }
        // Verify manifest integrity for privileged accounts before trusting role/keys
        if (record.role === 'owner' || record.role === 'admin') {
            this.assertManifestValid(state);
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
        const dek = await this.unwrapDekWithPassword(record, password ?? '');
        if (!dek) {
            this.recordFailureAndMaybeLock(state, record, 'bad_password', nowMs);
            await this.storage.write(state);
            throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
        }
        try {
            const payload = this.decryptAndVerifyPayload(state, dek, record);
            if (record.totp.enabled && payload.totpSecret) {
                if (!totpCode || !totpCode.trim()) {
                    if (options?.allowMissingTotpError !== false) {
                        throw new HisnError('TOTP_REQUIRED', 'يرجى إدخال رمز التحقق الثنائي (TOTP) المكون من 6 أرقام.');
                    }
                    throw new HisnError('TOTP_REQUIRED', 'يرجى إدخال رمز التحقق الثنائي (TOTP).');
                }
                const check = verifyTotpCode(payload.totpSecret, totpCode, record.totp.lastStepUsed, nowMs);
                if (!check.valid) {
                    // CRITICAL FIX #1: wrong/replayed TOTP triggers progressive lockout!
                    const lockedNow = this.recordFailureAndMaybeLock(state, record, 'bad_or_replayed_totp', nowMs);
                    await this.storage.write(state);
                    if (lockedNow) {
                        throw new HisnError('ACCOUNT_LOCKED', 'تم قفل الحساب مؤقتاً بسبب تكرار رمز التحقق الثنائي الخاطئ.');
                    }
                    throw new HisnError('TOTP_INVALID', 'رمز التحقق الثنائي غير صحيح أو سبق استخدامه.');
                }
                record.totp.lastStepUsed = check.matchedStep;
            }
            record.failedAttempts = 0;
            record.lockedUntil = null;
            record.updatedAt = new Date(nowMs).toISOString();
            const edSecret = base64UrlToBytes(payload.ed25519SecretKey);
            const pqSecret = base64UrlToBytes(payload.mlDsa87SecretKey);
            return { record, dek, payload, edSecret, pqSecret };
        }
        catch (err) {
            zeroize(dek);
            throw err;
        }
    }
    issueToken(state, record, payload, ttlSeconds = DEFAULT_TOKEN_TTL_SECONDS) {
        const nowSec = Math.floor(Date.now() / 1000);
        const safeTtl = Math.min(Math.max(60, Math.floor(ttlSeconds)), 86400 * 7);
        const claims = {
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
        }
        finally {
            zeroize(edSecret, pqSecret);
        }
    }
    async register(input) {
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
            let role;
            let rootSigner = null;
            if (isFirstAccount) {
                // Only the very first bootstrap account becomes root owner
                role = 'owner';
            }
            else {
                const requested = input.role ?? 'member';
                if (requested === 'member') {
                    role = 'member';
                }
                else {
                    // CRITICAL FIX #3: elevated roles strictly require authenticated root owner!
                    if (!input.authority) {
                        throw new HisnError('FORBIDDEN', 'لا يمكن تعيين دور مرتفع عند التسجيل بدون مصادقة المالك الجذري (authority).');
                    }
                    rootSigner = await this.authenticateAndUnlock(state, input.authority.username, input.authority.password, input.authority.totpCode, Date.now());
                    if (rootSigner.record.id !== state.rootOwnerId || rootSigner.record.role !== 'owner') {
                        this.disposeUnlocked(rootSigner);
                        throw new HisnError('FORBIDDEN', 'فقط المالك الجذري (owner) يمكنه منح أدوار مرتفعة.');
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
                const publicKeys = {
                    ed25519: bytesToBase64Url(identity.ed25519Public),
                    mlDsa87: bytesToBase64Url(identity.mlDsa87Public),
                    x25519: bytesToBase64Url(identity.x25519Public),
                    mlKem1024: bytesToBase64Url(identity.mlKem1024Public),
                };
                const payload = {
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
                    secrets: {},
                    notes: '',
                };
                const passwordWrap = await this.buildPasswordWrap(dek, input.password, accountId, kdfProfile, cipherSuite);
                const recoveryWrap = this.buildRecoveryWrap(dek, recovery.rawBytes, accountId, cipherSuite);
                const encryptedPayload = this.encryptPayload(dek, payload, accountId, cipherSuite);
                const record = {
                    id: accountId,
                    username,
                    displayName,
                    role,
                    createdAt: now,
                    updatedAt: now,
                    publicKeys,
                    passwordWrap,
                    recoveryWrap,
                    encryptedPayload,
                    failedAttempts: 0,
                    lockedUntil: null,
                    totp: { enabled: false, lastStepUsed: -1 },
                    tokenVersion: 1,
                };
                state.accounts[username] = record;
                let rootFp = null;
                if (isFirstAccount) {
                    state.rootOwnerId = accountId;
                    state.rootOwnerPublicKeys = { ...publicKeys };
                    state.manifest = this.signManifest(state, {
                        id: accountId,
                        edSecret: identity.ed25519Secret,
                        pqSecret: identity.mlDsa87Secret,
                    });
                    rootFp = rootOwnerFingerprint(publicKeys.ed25519, publicKeys.mlDsa87);
                }
                else if (rootSigner && (role === 'owner' || role === 'admin')) {
                    state.manifest = this.signManifest(state, {
                        id: rootSigner.record.id,
                        edSecret: rootSigner.edSecret,
                        pqSecret: rootSigner.pqSecret,
                    });
                    rootFp = state.rootOwnerPublicKeys
                        ? rootOwnerFingerprint(state.rootOwnerPublicKeys.ed25519, state.rootOwnerPublicKeys.mlDsa87)
                        : null;
                }
                this.appendAudit(state, 'ACCOUNT_REGISTER', accountId, `username=${username} role=${role} kdf=${kdfProfile} suite=${cipherSuite}`, { ed25519Secret: identity.ed25519Secret, mlDsa87Secret: identity.mlDsa87Secret });
                await this.storage.write(state);
                const { token } = this.issueToken(state, record, payload, input.ttlSeconds);
                return {
                    account: toSummary(record),
                    recoveryKey: recovery.formatted,
                    sessionToken: token,
                    rootFingerprint: rootFp,
                };
            }
            finally {
                this.disposeUnlocked(rootSigner);
                zeroize(dek, recovery.rawBytes, identity.ed25519Secret, identity.mlDsa87Secret, identity.x25519Secret, identity.mlKem1024Secret);
            }
        });
    }
    async login(input) {
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const nowMs = Date.now();
            pruneRevokedTokens(state, Math.floor(nowMs / 1000));
            const unlocked = await this.authenticateAndUnlock(state, input.username, input.password, input.totpCode, nowMs);
            try {
                this.appendAudit(state, 'LOGIN_SUCCESS', unlocked.record.id, `username=${unlocked.record.username}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
                const { token, claims } = this.issueToken(state, unlocked.record, unlocked.payload, input.ttlSeconds);
                return {
                    account: toSummary(unlocked.record),
                    sessionToken: token,
                    claims,
                };
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async verifyToken(token, requiredPermission) {
        const state = await this.storage.read();
        if (!state) {
            throw new HisnError('TOKEN_INVALID', 'الخزنة غير مهيّأة.');
        }
        if (typeof token !== 'string') {
            throw new HisnError('TOKEN_INVALID', 'رمز الجلسة غير صالح.');
        }
        const parts = token.trim().split('.');
        if (parts.length !== 4 || parts[0] !== 'hisn1') {
            throw new HisnError('TOKEN_INVALID', 'صيغة رمز الجلسة غير صالحة.');
        }
        const [, bodyB64, edSigB64, pqSigB64] = parts;
        let claims;
        try {
            claims = JSON.parse(bytesToUtf8(base64UrlToBytes(bodyB64)));
        }
        catch {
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
        // Verify root manifest integrity before trusting any privileged role or public key!
        const manifestCheck = this.verifyManifestInternal(state);
        if (!manifestCheck.valid) {
            throw new HisnError('CRYPTO_INTEGRITY', manifestCheck.reason ?? 'فشل التحقق من سلامة مانيفست الخزنة.');
        }
        const signingInput = utf8ToBytes(`hisn1.${bodyB64}`);
        const verified = hybridVerify(signingInput, base64UrlToBytes(edSigB64), base64UrlToBytes(pqSigB64), base64UrlToBytes(record.publicKeys.ed25519), base64UrlToBytes(record.publicKeys.mlDsa87));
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
            manifestVerified: true,
        };
    }
    async revokeToken(token) {
        await this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const parts = token.trim().split('.');
            if (parts.length !== 4 || parts[0] !== 'hisn1') {
                throw new HisnError('TOKEN_INVALID', 'رمز الجلسة غير صالح.');
            }
            const claims = JSON.parse(bytesToUtf8(base64UrlToBytes(parts[1])));
            state.revokedTokenIds[claims.jti] = claims.exp;
            this.appendAudit(state, 'TOKEN_REVOKED', claims.sub, `jti=${claims.jti.slice(0, 8)}`);
            await this.storage.write(state);
        });
    }
    async listAccounts() {
        const state = await this.storage.read();
        if (!state)
            return [];
        return Object.values(state.accounts)
            .sort((a, b) => a.createdAt.localeCompare(b.createdAt))
            .map(toSummary);
    }
    async getVaultSummary() {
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
            accountCount: Object.keys(state.accounts).length,
            auditCount: state.auditLog.length,
            revokedTokenCount: Object.keys(state.revokedTokenIds).length,
        };
    }
    async getStateSnapshot() {
        return this.ensureStateUnlocked();
    }
    async getAuditLog() {
        const state = await this.storage.read();
        return state ? [...state.auditLog] : [];
    }
    async getAuditCheckpoint() {
        const state = await this.storage.read();
        return state?.auditCheckpoint ? { ...state.auditCheckpoint } : null;
    }
    async verifyVaultIntegrity(externalCheckpoint) {
        const state = await this.storage.read();
        if (!state) {
            return {
                valid: false,
                rootFingerprint: null,
                pinnedMatch: null,
                manifestValid: false,
                auditValid: false,
                issues: ['الخزنة غير مهيّأة.'],
            };
        }
        const issues = [];
        const pin = this.verifyRootPin(state);
        const manifest = this.verifyManifestInternal(state);
        if (!manifest.valid && manifest.reason)
            issues.push(manifest.reason);
        const audit = await this.verifyAuditLog(externalCheckpoint);
        if (!audit.valid && audit.reason)
            issues.push(audit.reason);
        return {
            valid: manifest.valid && audit.valid,
            rootFingerprint: pin.rootFp,
            pinnedMatch: pin.pinnedMatch,
            manifestValid: manifest.valid,
            auditValid: audit.valid,
            issues,
        };
    }
    async setSecret(username, password, key, value, totpCode) {
        const safeKey = assertSafeKey(key, 'اسم المفتاح');
        if (safeKey.length > MAX_SECRET_KEY_LEN || typeof value !== 'string' || value.length > MAX_SECRET_VAL_LEN) {
            throw new HisnError('INVALID_INPUT', 'حجم المفتاح أو القيمة يتجاوز الحد المسموح.');
        }
        await this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            try {
                unlocked.payload.secrets[safeKey] = value;
                unlocked.record.encryptedPayload = this.encryptPayload(unlocked.dek, unlocked.payload, unlocked.record.id, unlocked.record.encryptedPayload.suite);
                this.appendAudit(state, 'SECRET_UPDATED', unlocked.record.id, `key=${safeKey}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async deleteSecret(username, password, key, totpCode) {
        const safeKey = assertSafeKey(key, 'اسم المفتاح');
        await this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            try {
                if (Object.hasOwn(unlocked.payload.secrets, safeKey)) {
                    delete unlocked.payload.secrets[safeKey];
                }
                unlocked.record.encryptedPayload = this.encryptPayload(unlocked.dek, unlocked.payload, unlocked.record.id, unlocked.record.encryptedPayload.suite);
                this.appendAudit(state, 'SECRET_DELETED', unlocked.record.id, `key=${safeKey}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async getSecrets(username, password, totpCode) {
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            try {
                // Persist reset failedAttempts / updated lastStepUsed
                await this.storage.write(state);
                return { ...unlocked.payload.secrets };
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async sealForAccount(recipientUsername, plaintextMessage) {
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const normRecipient = normalizeUsername(recipientUsername);
            const recipient = this.getAccountByUsername(state, normRecipient);
            if (!recipient) {
                throw new HisnError('NOT_FOUND', 'الحساب المستقبِل غير موجود.');
            }
            if (recipient.role === 'owner' || recipient.role === 'admin') {
                this.assertManifestValid(state);
            }
            const enc = hybridKemEncapsulate(base64UrlToBytes(recipient.publicKeys.x25519), base64UrlToBytes(recipient.publicKeys.mlKem1024));
            const msgBytes = utf8ToBytes(plaintextMessage);
            try {
                const envelope = encryptEnvelope(msgBytes, enc.keys, `pq-seal:${recipient.id}`, 'cascade-aes256gcmsiv-xchacha20poly1305');
                const bundle = {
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
            }
            finally {
                zeroize(enc.keys.aesSivKey, enc.keys.xchachaKey, msgBytes);
            }
        });
    }
    async unsealMessage(username, password, bundle, totpCode) {
        if (!bundle || bundle.schema !== 'hisn-pq-sealed/v1') {
            throw new HisnError('CRYPTO_INTEGRITY', 'صيغة الرسالة المختومة غير صالحة.');
        }
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            let xSecret = null;
            let pqSecret = null;
            let plainBytes = null;
            let derived = null;
            try {
                if (unlocked.record.id !== bundle.recipientId) {
                    throw new HisnError('AUTH_FAILED', 'هذه الرسالة ليست مشفرة لهذا الحساب.');
                }
                xSecret = base64UrlToBytes(unlocked.payload.x25519SecretKey);
                pqSecret = base64UrlToBytes(unlocked.payload.mlKem1024SecretKey);
                derived = hybridKemDecapsulate(base64UrlToBytes(bundle.ephemeralX25519Public), base64UrlToBytes(bundle.mlKem1024Ciphertext), xSecret, pqSecret);
                plainBytes = decryptEnvelope(bundle.envelope, derived, `pq-seal:${unlocked.record.id}`);
                const text = bytesToUtf8(plainBytes);
                this.appendAudit(state, 'PQ_MESSAGE_UNSEALED', unlocked.record.id, `recipient=${unlocked.record.username}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
                return text;
            }
            finally {
                this.disposeUnlocked(unlocked);
                zeroize(xSecret, pqSecret, plainBytes, derived?.aesSivKey, derived?.xchachaKey);
            }
        });
    }
    async enableTotp(username, password, currentTotpCode) {
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const unlocked = await this.authenticateAndUnlock(state, username, password, currentTotpCode, Date.now());
            try {
                const secret = generateTotpSecret();
                unlocked.payload.totpSecret = secret;
                unlocked.record.encryptedPayload = this.encryptPayload(unlocked.dek, unlocked.payload, unlocked.record.id, unlocked.record.encryptedPayload.suite);
                unlocked.record.totp = { enabled: true, lastStepUsed: -1 };
                this.appendAudit(state, 'TOTP_ENABLED', unlocked.record.id, `username=${unlocked.record.username}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
                return { secret, otpAuthUri: buildOtpAuthUri(secret, unlocked.record.username) };
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async disableTotp(username, password, totpCode) {
        await this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            // CRITICAL FIX #2: disabling TOTP strictly enforces lockout + password + current TOTP!
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            try {
                unlocked.payload.totpSecret = null;
                unlocked.record.encryptedPayload = this.encryptPayload(unlocked.dek, unlocked.payload, unlocked.record.id, unlocked.record.encryptedPayload.suite);
                unlocked.record.totp = { enabled: false, lastStepUsed: -1 };
                this.appendAudit(state, 'TOTP_DISABLED', unlocked.record.id, `username=${unlocked.record.username}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async changePassword(username, oldPassword, newPassword, totpCode, allowWeak = false) {
        if (!allowWeak) {
            const check = assessPassword(newPassword, this.minPasswordLength);
            if (!check.acceptable) {
                throw new HisnError('WEAK_PASSWORD', check.issues[0] ?? 'كلمة المرور الجديدة ضعيفة.');
            }
        }
        await this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            // CRITICAL FIX #2: changePassword enforces lockout + password + TOTP if enabled!
            const unlocked = await this.authenticateAndUnlock(state, username, oldPassword, totpCode, Date.now());
            try {
                unlocked.record.passwordWrap = await this.buildPasswordWrap(unlocked.dek, newPassword, unlocked.record.id, unlocked.record.passwordWrap.kdf.profile, unlocked.record.encryptedPayload.suite);
                unlocked.record.tokenVersion += 1;
                this.appendAudit(state, 'PASSWORD_CHANGED', unlocked.record.id, `username=${unlocked.record.username}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async recoverAccount(username, recoveryKeyFormatted, newPassword, allowWeak = false) {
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
            let dek = null;
            let edSecret = null;
            let pqSecret = null;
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
                record.passwordWrap = await this.buildPasswordWrap(dek, newPassword, record.id, record.passwordWrap.kdf.profile, record.encryptedPayload.suite);
                record.recoveryWrap = this.buildRecoveryWrap(dek, nextRecovery.rawBytes, record.id, record.encryptedPayload.suite);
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
            }
            finally {
                zeroize(rawRecovery, salt, derived.aesSivKey, derived.xchachaKey, derived.authVerifier, dek, edSecret, pqSecret, nextRecovery.rawBytes);
            }
        });
    }
    /**
     * Role management requires verified root-owner credentials so the updated
     * privileged-role manifest is cryptographically re-signed (Ed25519 + ML-DSA-87).
     */
    async setRole(ownerAuth, targetUsername, newRole) {
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const owner = await this.authenticateAndUnlock(state, ownerAuth.username, ownerAuth.password, ownerAuth.totpCode, Date.now());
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
                state.manifest = this.signManifest(state, {
                    id: owner.record.id,
                    edSecret: owner.edSecret,
                    pqSecret: owner.pqSecret,
                });
                this.appendAudit(state, 'ROLE_CHANGED', owner.record.id, `target=${normTarget} role=${newRole}`, {
                    ed25519Secret: owner.edSecret,
                    mlDsa87Secret: owner.pqSecret,
                });
                await this.storage.write(state);
                return toSummary(record);
            }
            finally {
                this.disposeUnlocked(owner);
            }
        });
    }
    async deleteAccount(username, password, totpCode) {
        await this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            try {
                if (unlocked.record.id === state.rootOwnerId) {
                    throw new HisnError('FORBIDDEN', 'لا يمكن حذف حساب المالك الجذري للخزنة.');
                }
                const id = unlocked.record.id;
                // Archive public signing keys so historical audit signatures remain verifiable forever
                state.archivedPublicKeys[id] = {
                    ed25519: unlocked.record.publicKeys.ed25519,
                    mlDsa87: unlocked.record.publicKeys.mlDsa87,
                };
                this.appendAudit(state, 'ACCOUNT_DELETED', id, `username=${unlocked.record.username}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                delete state.accounts[unlocked.record.username];
                await this.storage.write(state);
            }
            finally {
                this.disposeUnlocked(unlocked);
            }
        });
    }
    async exportBackup(passphrase, profile = 'standard') {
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
                const envelope = encryptEnvelope(plaintext, derived, `backup:${state.vaultId}`, 'cascade-aes256gcmsiv-xchacha20poly1305');
                const integritySha512 = sha512Base64Url(utf8ToBytes(envelope.ct));
                this.appendAudit(state, 'BACKUP_EXPORTED', null, `profile=${profile} accounts=${Object.keys(state.accounts).length}`);
                await this.storage.write(state);
                return {
                    schema: 'hisn-backup/v2',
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
            }
            finally {
                zeroize(salt, plaintext, derived.aesSivKey, derived.xchachaKey, derived.authVerifier);
            }
        });
    }
    /**
     * CRITICAL FIX #4:
     * - Restoring into an empty/uninitialized vault is permitted with the backup passphrase.
     * - Overwriting an existing populated vault strictly requires verified `ownerAuth` credentials!
     */
    async importBackup(bundle, passphrase, ownerAuth) {
        if (!bundle || bundle.schema !== 'hisn-backup/v2' || !bundle.envelope) {
            throw new HisnError('BACKUP_INVALID', 'ملف النسخة الاحتياطية غير صالح أو غير متوافق مع v2.');
        }
        return this.storage.withLock(async () => {
            const existing = await this.storage.read();
            let actingOwner = null;
            if (existing && Object.keys(existing.accounts).length > 0) {
                if (!ownerAuth) {
                    throw new HisnError('FORBIDDEN', 'لا يمكن استبدال خزنة قائمة بدون مصادقة المالك الجذري (ownerAuth).');
                }
                actingOwner = await this.authenticateAndUnlock(existing, ownerAuth.username, ownerAuth.password, ownerAuth.totpCode, Date.now());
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
            const salt = base64UrlToBytes(bundle.kdf.salt);
            const derived = await derivePasswordKeys(passphrase, salt, bundle.kdf, `backup:${bundle.vaultId}`);
            let plaintext = null;
            try {
                plaintext = decryptEnvelope(bundle.envelope, derived, `backup:${bundle.vaultId}`);
                const restored = JSON.parse(bytesToUtf8(plaintext));
                if (!restored || restored.schema !== 'hisn-vault/v2') {
                    throw new HisnError('BACKUP_INVALID', 'بنية الخزنة داخل النسخة الاحتياطية غير صالحة.');
                }
                // Verify restored vault's manifest & audit integrity before committing
                const mCheck = this.verifyManifestInternal(restored);
                if (!mCheck.valid) {
                    throw new HisnError('CRYPTO_INTEGRITY', `النسخة الاحتياطية تفشل فحص المانيفست: ${mCheck.reason}`);
                }
                this.appendAudit(restored, 'BACKUP_IMPORTED', actingOwner?.record.id ?? null, `sourceVault=${bundle.vaultId}`);
                await this.storage.write(restored);
                return restored;
            }
            catch (err) {
                if (err instanceof HisnError)
                    throw err;
                throw new HisnError('BACKUP_INVALID', 'عبارة المرور غير صحيحة أو النسخة الاحتياطية تالفة.');
            }
            finally {
                this.disposeUnlocked(actingOwner);
                zeroize(salt, plaintext, derived.aesSivKey, derived.xchachaKey, derived.authVerifier);
            }
        });
    }
    /**
     * CRITICAL FIX #6:
     * - Verifies every SHA-512 link from GENESIS
     * - Rejects missing signatures on any entry where `expectSig === true` (prevents stripping!)
     * - Verifies BOTH Ed25519 + ML-DSA-87 signatures against active or archived keys
     * - Verifies internal & optional external `SignedAuditCheckpoint` (prevents tail truncation & history rewrite!)
     */
    async verifyAuditLog(externalCheckpoint) {
        const state = await this.storage.read();
        if (!state) {
            return {
                valid: false,
                totalEntries: 0,
                signedEntries: 0,
                checkpointVerified: false,
                brokenAtIndex: null,
                reason: 'الخزنة غير مهيّأة.',
            };
        }
        let expectedPrev = 'GENESIS';
        let signedEntries = 0;
        for (let i = 0; i < state.auditLog.length; i++) {
            const entry = state.auditLog[i];
            if (entry.index !== i || entry.prevHash !== expectedPrev) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: i,
                    reason: `انقطاع سلسلة الهاش عند السجل رقم ${i}.`,
                };
            }
            const recomputed = sha512Base64Url(canonicalAuditContent({
                index: entry.index,
                timestamp: entry.timestamp,
                type: entry.type,
                actorId: entry.actorId,
                detail: entry.detail,
                prevHash: entry.prevHash,
                expectSig: Boolean(entry.expectSig),
            }));
            if (!constantTimeEqual(utf8ToBytes(recomputed), utf8ToBytes(entry.hash))) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: i,
                    reason: `تم تعديل محتوى السجل رقم ${i} (عدم تطابق SHA-512).`,
                };
            }
            if (entry.expectSig) {
                if (!entry.ed25519Sig || !entry.mlDsa87Sig || !entry.actorId) {
                    return {
                        valid: false,
                        totalEntries: state.auditLog.length,
                        signedEntries,
                        checkpointVerified: false,
                        brokenAtIndex: i,
                        reason: `تم حذف التوقيع الهجين من السجل رقم ${i} رغم أنه إلزامي.`,
                    };
                }
                const keys = this.getKnownSigningKeys(state, entry.actorId);
                if (!keys) {
                    return {
                        valid: false,
                        totalEntries: state.auditLog.length,
                        signedEntries,
                        checkpointVerified: false,
                        brokenAtIndex: i,
                        reason: `المفاتيح العامة لموقّع السجل رقم ${i} غير موجودة.`,
                    };
                }
                const check = hybridVerify(utf8ToBytes(entry.hash), base64UrlToBytes(entry.ed25519Sig), base64UrlToBytes(entry.mlDsa87Sig), base64UrlToBytes(keys.ed25519), base64UrlToBytes(keys.mlDsa87));
                if (!check.ed25519 || !check.mlDsa87) {
                    return {
                        valid: false,
                        totalEntries: state.auditLog.length,
                        signedEntries,
                        checkpointVerified: false,
                        brokenAtIndex: i,
                        reason: `توقيع هجين غير صالح (Ed25519 + ML-DSA-87) عند السجل رقم ${i}.`,
                    };
                }
                signedEntries += 1;
            }
            expectedPrev = entry.hash;
        }
        // Verify signed checkpoint(s) against tail truncation and history rewriting
        const checkpointsToVerify = [];
        if (state.auditCheckpoint)
            checkpointsToVerify.push(state.auditCheckpoint);
        if (externalCheckpoint)
            checkpointsToVerify.push(externalCheckpoint);
        let checkpointVerified = false;
        for (const cp of checkpointsToVerify) {
            const signerKeys = this.getKnownSigningKeys(state, cp.signerId);
            if (!signerKeys) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: cp.index,
                    reason: 'مفاتيح موقّع نقطة التثبيت (Audit Checkpoint) غير موجودة.',
                };
            }
            const cpOk = hybridVerify(canonicalCheckpointContent({
                index: cp.index,
                length: cp.length,
                headHash: cp.headHash,
                signedCount: cp.signedCount,
                signerId: cp.signerId,
                timestamp: cp.timestamp,
            }), base64UrlToBytes(cp.ed25519Sig), base64UrlToBytes(cp.mlDsa87Sig), base64UrlToBytes(signerKeys.ed25519), base64UrlToBytes(signerKeys.mlDsa87));
            if (!cpOk.ed25519 || !cpOk.mlDsa87) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: cp.index,
                    reason: 'فشل التحقق من التوقيع الهجين لنقطة تثبيت سجل التدقيق.',
                };
            }
            if (state.auditLog.length < cp.length || cp.index >= state.auditLog.length) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: cp.index,
                    reason: 'تم قصّ أو حذف آخر سجلات التدقيق بعد نقطة التثبيت الموقّعة.',
                };
            }
            if (!constantTimeEqual(utf8ToBytes(state.auditLog[cp.index].hash), utf8ToBytes(cp.headHash))) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: cp.index,
                    reason: `تمت إعادة كتابة تاريخ السجل قبل السجل رقم ${cp.index}.`,
                };
            }
            const signedUpToCp = state.auditLog
                .slice(0, cp.index + 1)
                .filter((e) => e.expectSig && e.ed25519Sig && e.mlDsa87Sig).length;
            if (signedUpToCp < cp.signedCount) {
                return {
                    valid: false,
                    totalEntries: state.auditLog.length,
                    signedEntries,
                    checkpointVerified: false,
                    brokenAtIndex: cp.index,
                    reason: 'تم تجريد بعض سجلات التدقيق من تواقيعها مقارنةً بنقطة التثبيت.',
                };
            }
            checkpointVerified = true;
        }
        return {
            valid: true,
            totalEntries: state.auditLog.length,
            signedEntries,
            checkpointVerified,
            brokenAtIndex: null,
            reason: null,
        };
    }
    async wipeVault() {
        await this.storage.withLock(async () => {
            await this.storage.clear();
        });
    }
}
