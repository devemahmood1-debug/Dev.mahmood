/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { KDF_PROFILES, assessPassword, assertValidKdfParams, base64UrlToBytes, buildOtpAuthUri, bytesToBase64Url, bytesToUtf8, constantTimeEqual, decryptEnvelope, deriveDekSubkeys, derivePasswordKeys, encryptEnvelope, expandDomainKeys, generateHybridIdentityKeys, generateRecoveryKey, generateTotpSecret, hybridKemDecapsulate, hybridKemEncapsulate, hybridSign, hybridVerify, keyFingerprint, parseRecoveryKey, randomBytes, rootOwnerFingerprint, sha512Base64Url, utf8ToBytes, uuidV4, verifyTotpCode, zeroize, } from './crypto.js';
import { HisnError, ROLE_PERMISSIONS, } from './types.js';
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const USERNAME_PATTERN = /^[a-z0-9._-]{3,32}$/;
const MAX_SECRET_KEY_LEN = 128;
const MAX_SECRET_VAL_LEN = 64 * 1024;
const MAX_FAILED_BEFORE_LOCK = 5;
const BASE_LOCK_SECONDS = 30;
const MAX_LOCK_SECONDS = 3600;
const DEFAULT_TOKEN_TTL_SECONDS = 3600;
/**
 * Audit event types that MUST ALWAYS carry a valid hybrid signature (Ed25519 + ML-DSA-87).
 * Prevents attackers from setting `expectSig: false` and recomputing the SHA-512 hash chain.
 */
const ALWAYS_SIGNED_AUDIT_TYPES = new Set([
    'ACCOUNT_REGISTER',
    'LOGIN_SUCCESS',
    'PASSWORD_CHANGED',
    'ACCOUNT_RECOVERED',
    'ROLE_CHANGED',
    'SECRET_UPDATED',
    'SECRET_DELETED',
    'TOTP_ENABLED',
    'TOTP_DISABLED',
    'PQ_MESSAGE_UNSEALED',
    'ACCOUNT_DELETED',
]);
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
function canonicalSelfCertContent(c) {
    return utf8ToBytes(JSON.stringify([
        c.v,
        c.vaultId,
        c.id,
        c.username,
        c.role,
        c.publicKeys.ed25519,
        c.publicKeys.mlDsa87,
        c.publicKeys.x25519,
        c.publicKeys.mlKem1024,
    ]));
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
    minManifestVersion;
    constructor(options) {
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
    async isInitialized() {
        return (await this.storage.read()) !== null;
    }
    createInitialState(options) {
        const now = new Date().toISOString();
        const state = {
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
    createSelfCertificate(vaultId, id, username, publicKeys, edSecret, pqSecret) {
        const base = {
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
    verifySelfCertificate(state, acc) {
        const cert = acc.selfCert;
        if (!cert || cert.v !== 1)
            return false;
        if (cert.vaultId !== state.vaultId ||
            cert.id !== acc.id ||
            cert.username !== acc.username ||
            cert.role !== 'member' ||
            acc.role !== 'member' ||
            !publicKeysEqual(cert.publicKeys, acc.publicKeys)) {
            return false;
        }
        const check = hybridVerify(canonicalSelfCertContent({
            v: cert.v,
            vaultId: cert.vaultId,
            id: cert.id,
            username: cert.username,
            role: cert.role,
            publicKeys: cert.publicKeys,
        }), base64UrlToBytes(cert.ed25519Sig), base64UrlToBytes(cert.mlDsa87Sig), base64UrlToBytes(acc.publicKeys.ed25519), base64UrlToBytes(acc.publicKeys.mlDsa87));
        return check.ed25519 && check.mlDsa87;
    }
    signManifest(state, rootSigner, upsertUsernames = []) {
        const nextVersion = (state.manifest?.version ?? 0) + 1;
        // Preserve existing root-signed grants for active accounts and refresh/add requested ones
        const accountGrants = {};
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
        const base = {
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
        if (m.v !== 1 ||
            !Number.isInteger(m.version) ||
            m.version < 1 ||
            m.vaultId !== state.vaultId ||
            m.rootOwnerId !== state.rootOwnerId) {
            return { valid: false, reason: 'إصدار المانيفست أو معرّف الخزنة غير صالح.' };
        }
        // CRITICAL FIX #4: reject rolled-back / replayed old manifest versions!
        if (this.minManifestVersion !== null && m.version < this.minManifestVersion) {
            return {
                valid: false,
                reason: `إصدار المانيفست (${m.version}) أقدم من الحد الأدنى المثبت (${this.minManifestVersion}) — تم كشف محاولة إعادة تشغيل مانيفست قديم.`,
            };
        }
        const sigCheck = hybridVerify(canonicalManifestContent({
            v: m.v,
            version: m.version,
            vaultId: m.vaultId,
            rootOwnerId: m.rootOwnerId,
            updatedAt: m.updatedAt,
            accountGrants: m.accountGrants,
        }), base64UrlToBytes(m.ed25519Sig), base64UrlToBytes(m.mlDsa87Sig), base64UrlToBytes(state.rootOwnerPublicKeys.ed25519), base64UrlToBytes(state.rootOwnerPublicKeys.mlDsa87));
        if (!sigCheck.ed25519 || !sigCheck.mlDsa87) {
            return { valid: false, reason: 'فشل التحقق من التوقيع الهجين لمانيفست صلاحيات الخزنة.' };
        }
        const rootAcc = this.getAccountById(state, state.rootOwnerId);
        if (rootAcc) {
            if (rootAcc.role !== 'owner' || !publicKeysEqual(rootAcc.publicKeys, state.rootOwnerPublicKeys)) {
                return { valid: false, reason: 'تم تعديل دور أو مفاتيح المالك الجذري داخل ملف الخزنة.' };
            }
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
            }
            else {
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
    assertManifestValid(state) {
        const check = this.verifyManifestInternal(state);
        if (!check.valid) {
            throw new HisnError('CRYPTO_INTEGRITY', check.reason ?? 'فشل التحقق من سلامة مانيفست الخزنة.');
        }
    }
    assertAccountIdentityValid(state, acc) {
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
    appendAudit(state, type, actorId, detail, signer) {
        const prev = state.auditLog.length > 0 ? state.auditLog[state.auditLog.length - 1] : null;
        const expectSig = Boolean(signer) || ALWAYS_SIGNED_AUDIT_TYPES.has(type);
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
        assertValidKdfParams(record.passwordWrap?.kdf);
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
     * Unified authentication gate across ALL sensitive operations.
     * CRITICAL FIX #2: TOTP enforcement depends SOLELY on encrypted `payload.totpSecret`
     * and encrypted `payload.totpLastStepUsed` — NEVER on unprotected `record.totp.enabled`!
     */
    async authenticateAndUnlock(state, rawUsername, password, totpCode, nowMs) {
        const dummyKdf = KDF_PROFILES[state.defaultKdfProfile] ?? KDF_PROFILES.standard;
        let username;
        try {
            username = normalizeUsername(rawUsername);
        }
        catch {
            const dummy = await derivePasswordKeys(password ?? '', base64UrlToBytes(state.dummySalt), dummyKdf, 'dummy');
            zeroize(dummy.aesSivKey, dummy.xchachaKey, dummy.authVerifier);
            throw new HisnError('AUTH_FAILED', 'بيانات الدخول غير صحيحة.');
        }
        const record = this.getAccountByUsername(state, username);
        if (!record) {
            const dummy = await derivePasswordKeys(password ?? '', base64UrlToBytes(state.dummySalt), dummyKdf, 'dummy');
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
            if (payload.totpSecret) {
                if (!totpCode || !totpCode.trim()) {
                    throw new HisnError('TOTP_REQUIRED', 'يرجى إدخال رمز التحقق الثنائي (TOTP) المكون من 6 أرقام.');
                }
                const encryptedLastStep = typeof payload.totpLastStepUsed === 'number' && Number.isInteger(payload.totpLastStepUsed)
                    ? payload.totpLastStepUsed
                    : -1;
                const check = verifyTotpCode(payload.totpSecret, totpCode, encryptedLastStep, nowMs);
                if (!check.valid) {
                    const lockedNow = this.recordFailureAndMaybeLock(state, record, 'bad_or_replayed_totp', nowMs);
                    await this.storage.write(state);
                    if (lockedNow) {
                        throw new HisnError('ACCOUNT_LOCKED', 'تم قفل الحساب مؤقتاً بسبب تكرار رمز التحقق الثنائي الخاطئ.');
                    }
                    throw new HisnError('TOTP_INVALID', 'رمز التحقق الثنائي غير صحيح أو سبق استخدامه.');
                }
                // Persist replay-protection counter SOLELY inside encrypted payload; never rely on or leak via plaintext record.totp.lastStepUsed
                payload.totpLastStepUsed = check.matchedStep;
                record.totp.enabled = true;
                record.totp.lastStepUsed = -1;
                record.encryptedPayload = this.encryptPayload(dek, payload, record.id, record.encryptedPayload.suite);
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
                role = 'owner';
            }
            else {
                const hasStaleGrant = Boolean(state.manifest && Object.hasOwn(state.manifest.accountGrants, username));
                const requested = input.role ?? 'member';
                if (requested === 'member' && !input.authority && !hasStaleGrant) {
                    role = 'member';
                }
                else {
                    if (!input.authority) {
                        throw new HisnError('FORBIDDEN', hasStaleGrant
                            ? 'اسم المستخدم لا يزال مرتبطاً بمنحة سابقة في المانيفست. يتطلب إعادة تسجيله مصادقة المالك الجذري (authority) لتحديث المانيفست.'
                            : 'لا يمكن تعيين دور مرتفع عند التسجيل بدون مصادقة المالك الجذري (authority).');
                    }
                    rootSigner = await this.authenticateAndUnlock(state, input.authority.username, input.authority.password, input.authority.totpCode, Date.now());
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
                    totpLastStepUsed: -1,
                    secrets: {},
                    notes: '',
                };
                const passwordWrap = await this.buildPasswordWrap(dek, input.password, accountId, kdfProfile, cipherSuite);
                const recoveryWrap = this.buildRecoveryWrap(dek, recovery.rawBytes, accountId, cipherSuite);
                const encryptedPayload = this.encryptPayload(dek, payload, accountId, cipherSuite);
                const selfCert = role === 'member'
                    ? this.createSelfCertificate(state.vaultId, accountId, username, publicKeys, identity.ed25519Secret, identity.mlDsa87Secret)
                    : undefined;
                const record = {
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
                let rootFp = null;
                if (isFirstAccount) {
                    state.rootOwnerId = accountId;
                    state.rootOwnerPublicKeys = { ...publicKeys };
                    state.manifest = this.signManifest(state, {
                        id: accountId,
                        edSecret: identity.ed25519Secret,
                        pqSecret: identity.mlDsa87Secret,
                    }, [username]);
                    rootFp = rootOwnerFingerprint(publicKeys.ed25519, publicKeys.mlDsa87);
                }
                else if (rootSigner) {
                    state.manifest = this.signManifest(state, {
                        id: rootSigner.record.id,
                        edSecret: rootSigner.edSecret,
                        pqSecret: rootSigner.pqSecret,
                    }, [username]);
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
                    manifestVersion: state.manifest?.version ?? null,
                };
            }
            finally {
                this.disposeUnlocked(rootSigner);
                zeroize(dek, recovery.rawBytes, identity.ed25519Secret, identity.mlDsa87Secret, identity.x25519Secret, identity.mlKem1024Secret);
            }
        });
    }
    /**
     * Lets the root owner cryptographically endorse an unendorsed member's public keys & role
     * into the monotonic root-signed manifest.
     */
    async endorseAccount(ownerAuth, targetUsername) {
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const owner = await this.authenticateAndUnlock(state, ownerAuth.username, ownerAuth.password, ownerAuth.totpCode, Date.now());
            try {
                if (owner.record.id !== state.rootOwnerId || owner.record.role !== 'owner') {
                    throw new HisnError('FORBIDDEN', 'فقط المالك الجذري يمكنه توثيق الحسابات في المانيفست.');
                }
                const normTarget = normalizeUsername(targetUsername);
                const record = this.getAccountByUsername(state, normTarget);
                if (!record)
                    throw new HisnError('NOT_FOUND', 'الحساب المطلوب غير موجود.');
                this.assertAccountIdentityValid(state, record);
                state.manifest = this.signManifest(state, { id: owner.record.id, edSecret: owner.edSecret, pqSecret: owner.pqSecret }, [normTarget]);
                this.appendAudit(state, 'ROLE_CHANGED', owner.record.id, `endorsed=${normTarget} v=${state.manifest.version}`, {
                    ed25519Secret: owner.edSecret,
                    mlDsa87Secret: owner.pqSecret,
                });
                await this.storage.write(state);
                return { manifestVersion: state.manifest.version };
            }
            finally {
                this.disposeUnlocked(owner);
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
        // Verifies manifest signature, minManifestVersion, root pin, AND account grant / selfCert!
        this.assertAccountIdentityValid(state, record);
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
            manifestVersion: state.manifest?.version ?? null,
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
            manifestVersion: state.manifest?.version ?? null,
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
                manifestVersion: null,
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
            manifestVersion: state.manifest?.version ?? null,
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
            // CRITICAL FIX #3: verify recipient's encryption public keys (manifest OR selfCert) BEFORE sealing!
            this.assertAccountIdentityValid(state, recipient);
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
                unlocked.payload.totpLastStepUsed = -1;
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
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            try {
                unlocked.payload.totpSecret = null;
                unlocked.payload.totpLastStepUsed = -1;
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
                // Increment monotonic manifest version & record target in accountGrants (even for member/viewer!)
                state.manifest = this.signManifest(state, { id: owner.record.id, edSecret: owner.edSecret, pqSecret: owner.pqSecret }, [normTarget]);
                this.appendAudit(state, 'ROLE_CHANGED', owner.record.id, `target=${normTarget} role=${newRole} v=${state.manifest.version}`, { ed25519Secret: owner.edSecret, mlDsa87Secret: owner.pqSecret });
                await this.storage.write(state);
                return { account: toSummary(record), manifestVersion: state.manifest.version };
            }
            finally {
                this.disposeUnlocked(owner);
            }
        });
    }
    async deleteAccount(username, password, totpCode, ownerAuth) {
        return this.storage.withLock(async () => {
            const state = await this.ensureStateUnlocked();
            const unlocked = await this.authenticateAndUnlock(state, username, password, totpCode, Date.now());
            let rootSigner = null;
            try {
                if (unlocked.record.id === state.rootOwnerId) {
                    throw new HisnError('FORBIDDEN', 'لا يمكن حذف حساب المالك الجذري للخزنة.');
                }
                const targetUsername = unlocked.record.username;
                const hasManifestGrant = Boolean(state.manifest && Object.hasOwn(state.manifest.accountGrants, targetUsername));
                if (hasManifestGrant) {
                    if (!ownerAuth) {
                        throw new HisnError('FORBIDDEN', 'حذف حساب موثّق في المانيفست يتطلب مصادقة المالك الجذري (ownerAuth) لإزالة منحته وإعادة توقيع المانيفست.');
                    }
                    rootSigner = await this.authenticateAndUnlock(state, ownerAuth.username, ownerAuth.password, ownerAuth.totpCode, Date.now());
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
                this.appendAudit(state, 'ACCOUNT_DELETED', id, `username=${targetUsername}${rootSigner ? ` manifestV=${state.manifest?.version ?? ''}` : ''}`, {
                    ed25519Secret: unlocked.edSecret,
                    mlDsa87Secret: unlocked.pqSecret,
                });
                await this.storage.write(state);
                return { manifestVersion: state.manifest?.version ?? null };
            }
            finally {
                this.disposeUnlocked(rootSigner);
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
            }
            finally {
                zeroize(salt, plaintext, derived.aesSivKey, derived.xchachaKey, derived.authVerifier);
            }
        });
    }
    async importBackup(bundle, passphrase, ownerAuth) {
        if (!bundle || bundle.schema !== 'hisn-backup/v3' || !bundle.envelope) {
            throw new HisnError('BACKUP_INVALID', 'ملف النسخة الاحتياطية غير صالح أو غير متوافق مع v3.');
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
            try {
                assertValidKdfParams(bundle.kdf);
            }
            catch (err) {
                this.disposeUnlocked(actingOwner);
                throw err;
            }
            const salt = base64UrlToBytes(bundle.kdf.salt);
            const derived = await derivePasswordKeys(passphrase, salt, bundle.kdf, `backup:${bundle.vaultId}`);
            let plaintext = null;
            try {
                plaintext = decryptEnvelope(bundle.envelope, derived, `backup:${bundle.vaultId}`);
                const restored = JSON.parse(bytesToUtf8(plaintext));
                if (!restored || restored.schema !== 'hisn-vault/v3') {
                    throw new HisnError('BACKUP_INVALID', 'بنية الخزنة داخل النسخة الاحتياطية غير صالحة.');
                }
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
     * CRITICAL FIX #1:
     * - Missing `auditCheckpoint` in a populated vault MUST FAIL!
     * - Any entry whose type is in `ALWAYS_SIGNED_AUDIT_TYPES` MUST have `expectSig === true`
     *   AND valid Ed25519 + ML-DSA-87 signatures (prevents setting expectSig:false + recomputing chain!).
     * - Verifies both internal and optional external `SignedAuditCheckpoint`.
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
            const mustBeSigned = Boolean(entry.expectSig) || ALWAYS_SIGNED_AUDIT_TYPES.has(entry.type);
            if (mustBeSigned) {
                if (!entry.expectSig || !entry.ed25519Sig || !entry.mlDsa87Sig || !entry.actorId) {
                    return {
                        valid: false,
                        totalEntries: state.auditLog.length,
                        signedEntries,
                        checkpointVerified: false,
                        brokenAtIndex: i,
                        reason: `السجل الحساس رقم ${i} (${entry.type}) يجب أن يحمل توقيعاً هجيناً صالحاً (expectSig + Ed25519 + ML-DSA-87).`,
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
        // Missing auditCheckpoint in any populated vault (or one with signed events) MUST FAIL!
        const requiresCheckpoint = Object.keys(state.accounts).length > 0 || state.rootOwnerId !== null || signedEntries > 0;
        if (requiresCheckpoint && !state.auditCheckpoint) {
            return {
                valid: false,
                totalEntries: state.auditLog.length,
                signedEntries,
                checkpointVerified: false,
                brokenAtIndex: 0,
                reason: 'نقطة التثبيت الموقّعة (auditCheckpoint) مفقودة — يُرفض السجل لمنع التزوير.',
            };
        }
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
    /**
     * CRITICAL FIX #5:
     * Clearing a populated vault strictly requires verified root-owner credentials
     * so callers cannot bypass importBackup authorization by calling wipeVault() first!
     */
    async wipeVault(ownerAuth) {
        await this.storage.withLock(async () => {
            const existing = await this.storage.read();
            if (existing && (Object.keys(existing.accounts).length > 0 || existing.rootOwnerId !== null)) {
                if (!ownerAuth) {
                    throw new HisnError('FORBIDDEN', 'لا يمكن مسح خزنة تحتوي على حسابات بدون مصادقة المالك الجذري.');
                }
                const owner = await this.authenticateAndUnlock(existing, ownerAuth.username, ownerAuth.password, ownerAuth.totpCode, Date.now());
                try {
                    if (owner.record.id !== existing.rootOwnerId || owner.record.role !== 'owner') {
                        throw new HisnError('FORBIDDEN', 'فقط المالك الجذري للخزنة يمكنه مسحها.');
                    }
                }
                finally {
                    this.disposeUnlocked(owner);
                }
            }
            await this.storage.clear();
        });
    }
}
