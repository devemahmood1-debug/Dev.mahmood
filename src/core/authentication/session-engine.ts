/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Session Engine:
 * Issues and verifies hybrid-signed (`Ed25519 + ML-DSA-87`) session tokens carrying
 * authoritative `mfa` (true ONLY when TOTP was actually verified) and proof-verified `deviceId`.
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  hybridSign,
  hybridVerify,
  randomBytes,
  sha512Base64Url,
  strictBase64UrlToBytes,
  utf8ToBytes,
  uuidV4,
  zeroize,
} from '../crypto.ts';
import {
  AccountPrivatePayload,
  AccountRecord,
  DeviceChallenge,
  HisnError,
  ROLE_PERMISSIONS,
  SessionClaims,
  VaultState,
} from '../types.ts';
import {
  CRYPTO_KEY_LENGTHS,
  MAX_USED_DEVICE_CHALLENGES,
  pruneUsedDeviceChallenges,
  validateSessionClaims,
  validateTokenFormat,
} from '../validation.ts';

export const DEFAULT_TOKEN_TTL_SECONDS = 3600;
export const DEFAULT_DEVICE_CHALLENGE_TTL_SECONDS = 120;
export const MAX_DEVICE_CHALLENGE_TTL_SECONDS = 300;
export const MIN_DEVICE_CHALLENGE_TTL_SECONDS = 15;

export interface DeviceProof {
  deviceId: string;
  /** Single-use exact 32-byte canonical Base64URL CSPRNG challenge returned by `issueDeviceChallenge()` */
  challenge: string;
  /** Unix epoch seconds matching the issued challenge expiry */
  expiresAt: number;
  /** Canonical Base64URL Ed25519 signature over `hisn-device-auth/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}` */
  signature: string;
}

/**
 * Storage contract for active (unconsumed) single-use device challenges.
 *
 * BREAKING CHANGE (v0.4.0):
 * - The legacy `consume()`-before-verify path and two-step `peek()` + `consume()` pattern
 *   have been removed to eliminate Challenge DoS and read-then-delete race conditions.
 * - Custom stores MUST implement BOTH `save()` and atomic `consumeIf()`.
 * - `SessionEngine` validates this contract at construction time and throws `INVALID_INPUT`
 *   if a custom store is missing either method.
 * - For `MemoryChallengeStore`, challenges exist in process memory ONLY and do NOT persist across restarts.
 */
export interface ChallengeStore {
  /**
   * Persists a newly issued active challenge digest.
   *
   * Security contract:
   * - MUST reject duplicate active digests (never silently overwrite).
   * - MUST NOT evict unexpired entries; fail closed with `CAPACITY_EXCEEDED` when full.
   * - MUST reject invalid or non-safe-integer `issuedAt`/`expiresAt` values.
   */
  save(digest: string, meta: DeviceChallenge): void;
  /**
   * Atomically inspects an unexpired challenge and removes it ONLY IF `predicate(meta)` returns strictly `true`.
   *
   * Security contract:
   * - If missing or expired (`meta.expiresAt <= nowSec`), MUST return `null` without deleting unrelated active entries.
   * - MUST pass a shallow copy (snapshot) of the stored metadata to `predicate(meta)` BEFORE deleting the entry.
   * - If `predicate(meta)` returns `false`, returns a non-boolean, or throws, the challenge MUST remain stored and unconsumed.
   * - If `predicate(meta)` returns `true`, the challenge MUST be removed atomically within the same critical section
   *   so two concurrent callers can NEVER both succeed (and MUST guard against re-entrant modification).
   * - Multi-process or distributed custom stores must enforce this atomicity in their backing store
   *   (e.g., transaction, mutex, or atomic compare-and-delete).
   */
  consumeIf(
    digest: string,
    nowSec: number,
    predicate: (meta: DeviceChallenge) => boolean,
  ): DeviceChallenge | null;
}

function assertValidNowSec(nowSec: number): number {
  if (typeof nowSec !== 'number' || !Number.isSafeInteger(nowSec) || nowSec <= 0) {
    throw new HisnError('INVALID_INPUT', 'طابع الوقت الحالي (nowSec) غير صالح.');
  }
  return nowSec;
}

function assertValidChallengeStore(store: unknown): ChallengeStore {
  if (
    !store ||
    typeof store !== 'object' ||
    typeof (store as Partial<ChallengeStore>).save !== 'function' ||
    typeof (store as Partial<ChallengeStore>).consumeIf !== 'function'
  ) {
    throw new HisnError(
      'INVALID_INPUT',
      'تطبيق ChallengeStore المخصص غير متوافق أمنياً: يجب توفير الدالتين save() وconsumeIf() الذرّيتين (تمت إزالة مسار consume()/peek() القديم لمنع إتلاف التحدي والسباق).',
    );
  }
  return store as ChallengeStore;
}

/**
 * Default in-memory `ChallengeStore`.
 *
 * IMPORTANT: Entries are stored in process memory ONLY and are NOT persisted across restarts.
 * - After a restart, previously issued unconsumed challenges are lost (fail-closed: rejected).
 * - Already-consumed challenges are separately recorded in `VaultState.usedDeviceChallenges`
 *   (persisted by the vault's `StorageAdapter`) to prevent cross-restart replays even when
 *   paired with a custom persistent `ChallengeStore`.
 * - Unexpired entries are never silently evicted; when full, `save()` fails closed with `CAPACITY_EXCEEDED`.
 */
export class MemoryChallengeStore implements ChallengeStore {
  private readonly entries = new Map<string, DeviceChallenge>();

  private prune(nowSec: number): void {
    for (const [k, v] of this.entries.entries()) {
      if (!Number.isSafeInteger(v.expiresAt) || v.expiresAt <= nowSec) {
        this.entries.delete(k);
      }
    }
  }

  save(digest: string, meta: DeviceChallenge): void {
    if (typeof digest !== 'string' || digest.length === 0) {
      throw new HisnError('INVALID_INPUT', 'بصمة تحدي الجهاز غير صالحة.');
    }
    if (
      !meta ||
      typeof meta.vaultId !== 'string' ||
      meta.vaultId.length === 0 ||
      typeof meta.accountId !== 'string' ||
      meta.accountId.length === 0 ||
      typeof meta.deviceId !== 'string' ||
      meta.deviceId.length === 0 ||
      typeof meta.challenge !== 'string' ||
      meta.challenge.length === 0 ||
      !Number.isSafeInteger(meta.issuedAt) ||
      meta.issuedAt <= 0 ||
      !Number.isSafeInteger(meta.expiresAt) ||
      meta.expiresAt <= meta.issuedAt
    ) {
      throw new HisnError('INVALID_INPUT', 'بيانات تحدي الجهاز غير صالحة للحفظ.');
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (Number.isSafeInteger(nowSec) && nowSec > 0) {
      this.prune(nowSec);
    }
    if (this.entries.has(digest)) {
      throw new HisnError('AUTH_FAILED', 'تحدي الجهاز هذا مسجّل مسبقاً ولا يمكن إعادة إصداره.');
    }
    if (this.entries.size >= MAX_USED_DEVICE_CHALLENGES) {
      throw new HisnError('CAPACITY_EXCEEDED', 'سجل تحديات الأجهزة النشطة ممتلئ مؤقتاً. حاول بعد قليل.');
    }
    this.entries.set(digest, { ...meta });
  }

  consumeIf(
    digest: string,
    nowSec: number,
    predicate: (meta: DeviceChallenge) => boolean,
  ): DeviceChallenge | null {
    assertValidNowSec(nowSec);
    if (typeof digest !== 'string' || digest.length === 0) {
      return null;
    }
    if (typeof predicate !== 'function') {
      throw new HisnError('INVALID_INPUT', 'دالة التحقق (predicate) مطلوبة لعملية consumeIf.');
    }
    this.prune(nowSec);
    const meta = this.entries.get(digest);
    if (!meta || meta.expiresAt <= nowSec) return null;
    const snapshot: DeviceChallenge = { ...meta };
    if (predicate(snapshot) !== true) {
      return null;
    }
    // Re-check reference equality in case a re-entrant predicate deleted/replaced this entry.
    if (this.entries.get(digest) !== meta) {
      return null;
    }
    this.entries.delete(digest);
    return snapshot;
  }
}

export function computeDeviceChallengeDigest(
  vaultId: string,
  accountId: string,
  deviceId: string,
  challenge: string,
  expiresAt: number,
): string {
  return sha512Base64Url(
    utf8ToBytes(`hisn-device-challenge/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}`),
  );
}

export function canonicalDeviceProofMessage(
  vaultId: string,
  accountId: string,
  deviceId: string,
  challenge: string,
  expiresAt: number,
): Uint8Array {
  return utf8ToBytes(`hisn-device-auth/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}`);
}

export class SessionEngine {
  private readonly challengeStore: ChallengeStore;

  constructor(challengeStore?: ChallengeStore) {
    this.challengeStore =
      challengeStore === undefined ? new MemoryChallengeStore() : assertValidChallengeStore(challengeStore);
  }

  /**
   * Issues a short-lived, single-use 32-byte CSPRNG challenge bound to `(vaultId, accountId, deviceId, expiresAt)`.
   * Rejects non-finite or non-positive `ttlSeconds` and invalid `nowSec`.
   * Finite positive `ttlSeconds` values are clamped to `[MIN_DEVICE_CHALLENGE_TTL_SECONDS, MAX_DEVICE_CHALLENGE_TTL_SECONDS]`.
   */
  issueDeviceChallenge(
    vaultId: string,
    accountId: string,
    deviceId: string,
    ttlSeconds: number = DEFAULT_DEVICE_CHALLENGE_TTL_SECONDS,
    nowSec: number = Math.floor(Date.now() / 1000),
    options?: { persistInStore?: boolean },
  ): DeviceChallenge {
    if (
      typeof vaultId !== 'string' ||
      vaultId.length === 0 ||
      typeof accountId !== 'string' ||
      accountId.length === 0 ||
      typeof deviceId !== 'string' ||
      deviceId.length === 0
    ) {
      throw new HisnError('INVALID_INPUT', 'معرّفات الخزنة أو الحساب أو الجهاز مطلوبة لإصدار التحدي.');
    }
    assertValidNowSec(nowSec);
    if (typeof ttlSeconds !== 'number' || !Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
      throw new HisnError('INVALID_INPUT', 'مدة صلاحية تحدي الجهاز (ttlSeconds) غير صالحة.');
    }
    const safeTtl = Math.min(
      Math.max(MIN_DEVICE_CHALLENGE_TTL_SECONDS, Math.floor(ttlSeconds)),
      MAX_DEVICE_CHALLENGE_TTL_SECONDS,
    );
    const expiresAt = nowSec + safeTtl;
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= nowSec) {
      throw new HisnError('INVALID_INPUT', 'تعذّر حساب وقت انتهاء صلاحية تحدي الجهاز بأمان.');
    }
    const challenge = bytesToBase64Url(randomBytes(32));
    const meta: DeviceChallenge = {
      vaultId,
      accountId,
      deviceId,
      challenge,
      issuedAt: nowSec,
      expiresAt,
    };
    if (options?.persistInStore !== false) {
      const digest = computeDeviceChallengeDigest(vaultId, accountId, deviceId, challenge, expiresAt);
      this.challengeStore.save(digest, meta);
    }
    return meta;
  }

  /**
   * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device.
   *
   * Ordering & atomic single-use guarantees:
   * 1. Validates `nowSec`, proof structure, expiry bounds, exact 32-byte canonical Base64URL challenge,
   *    enrolled device public key, and canonical Base64URL Ed25519 signature.
   * 2. Rejects digests already recorded in persisted `state.usedDeviceChallenges` and fails closed on
   *    `CAPACITY_EXCEEDED` BEFORE touching the active challenge store.
   * 3. Calls `challengeStore.consumeIf(digest, nowSec, predicate)` as a SINGLE atomic operation where
   *    both metadata binding AND Ed25519 signature verification run inside `predicate` BEFORE removal.
   *    Invalid signatures return `false`, leaving valid challenges unconsumed (no Challenge DoS).
   * 4. Double-checks post-conditions to fail closed against misbehaving custom `ChallengeStore` implementations
   *    (e.g., ignoring `false`, invoking `predicate` multiple times, or returning mismatched/non-object values).
   * 5. Records the consumed digest in `state.usedDeviceChallenges` (expiration-only pruning; fails closed if full).
   *    (Note: `MemoryChallengeStore` itself is in-memory only; cross-restart replay protection of
   *    consumed challenges relies on persisting `state.usedDeviceChallenges` via the `StorageAdapter`.)
   */
  verifyDeviceProof(
    state: VaultState,
    record: AccountRecord,
    payload: AccountPrivatePayload,
    proof: DeviceProof,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): string {
    assertValidNowSec(nowSec);
    if (
      !proof ||
      typeof proof.deviceId !== 'string' ||
      proof.deviceId.length === 0 ||
      typeof proof.challenge !== 'string' ||
      proof.challenge.length === 0 ||
      typeof proof.expiresAt !== 'number' ||
      typeof proof.signature !== 'string' ||
      proof.signature.length === 0
    ) {
      throw new HisnError('AUTH_FAILED', 'إثبات ملكية الجهاز غير مكتمل أو يفتقد إلى تحدي الاستخدام الواحد (challenge).');
    }
    if (!Number.isSafeInteger(proof.expiresAt) || proof.expiresAt <= nowSec) {
      throw new HisnError('AUTH_FAILED', 'انتهت صلاحية تحدي إثبات ملكية الجهاز.');
    }
    if (proof.expiresAt - nowSec > MAX_DEVICE_CHALLENGE_TTL_SECONDS + 5) {
      throw new HisnError('AUTH_FAILED', 'مدة صلاحية تحدي الجهاز تتجاوز الحد المسموح.');
    }

    let challengeBytes: Uint8Array;
    try {
      challengeBytes = strictBase64UrlToBytes(proof.challenge);
    } catch {
      throw new HisnError('AUTH_FAILED', 'ترميز تحدي الجهاز غير صالح أو غير قياسي.');
    }
    if (challengeBytes.length !== 32) {
      throw new HisnError('AUTH_FAILED', 'طول تحدي الجهاز يجب أن يكون 32 بايت بالضبط.');
    }

    const enrolled = payload.trustedDevices;
    if (!enrolled || !Object.hasOwn(enrolled, proof.deviceId)) {
      throw new HisnError('FORBIDDEN', 'هذا الجهاز غير مسجّل كجهاز موثوق لهذا الحساب.');
    }

    let pubKey: Uint8Array;
    let sig: Uint8Array;
    try {
      pubKey = strictBase64UrlToBytes(enrolled[proof.deviceId]);
      sig = strictBase64UrlToBytes(proof.signature);
    } catch {
      throw new HisnError('AUTH_FAILED', 'مفتاح أو توقيع إثبات الجهاز غير صالح أو غير قياسي.');
    }
    if (
      pubKey.length !== CRYPTO_KEY_LENGTHS.ed25519Public ||
      sig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature
    ) {
      throw new HisnError('AUTH_FAILED', 'مفتاح أو توقيع إثبات الجهاز غير صالح.');
    }

    const digest = computeDeviceChallengeDigest(
      state.vaultId,
      record.id,
      proof.deviceId,
      proof.challenge,
      proof.expiresAt,
    );

    if (state.usedDeviceChallenges && Object.hasOwn(state.usedDeviceChallenges, digest)) {
      throw new HisnError('AUTH_FAILED', 'تم استخدام تحدي الجهاز هذا مسبقاً (حماية ضد إعادة التشغيل Replay).');
    }

    // Fail closed on full persisted replay log BEFORE attempting to consume the active challenge.
    if (state.usedDeviceChallenges) {
      pruneUsedDeviceChallenges(state.usedDeviceChallenges, nowSec);
    }

    const matchesIssued = (issued: unknown): issued is DeviceChallenge => {
      if (!issued || typeof issued !== 'object') return false;
      const meta = issued as Partial<DeviceChallenge>;
      return (
        meta.vaultId === state.vaultId &&
        meta.accountId === record.id &&
        meta.deviceId === proof.deviceId &&
        meta.challenge === proof.challenge &&
        typeof meta.expiresAt === 'number' &&
        Number.isSafeInteger(meta.expiresAt) &&
        meta.expiresAt === proof.expiresAt &&
        meta.expiresAt > nowSec
      );
    };

    const message = canonicalDeviceProofMessage(
      state.vaultId,
      record.id,
      proof.deviceId,
      proof.challenge,
      proof.expiresAt,
    );

    const verifySig = (): boolean => {
      try {
        return ed25519.verify(sig, message, pubKey);
      } catch {
        return false;
      }
    };

    let predicateInvoked = false;
    let predicateAccepted = false;
    let sigFailed = false;
    let acceptedSnapshot: DeviceChallenge | null = null;

    const consumed = this.challengeStore.consumeIf(digest, nowSec, (candidate) => {
      if (predicateInvoked) {
        return false;
      }
      predicateInvoked = true;
      if (!matchesIssued(candidate)) {
        return false;
      }
      if (!verifySig()) {
        sigFailed = true;
        return false;
      }
      predicateAccepted = true;
      acceptedSnapshot = {
        vaultId: candidate.vaultId,
        accountId: candidate.accountId,
        deviceId: candidate.deviceId,
        challenge: candidate.challenge,
        issuedAt: candidate.issuedAt,
        expiresAt: candidate.expiresAt,
      };
      return true;
    });

    if (sigFailed) {
      throw new HisnError('AUTH_FAILED', 'فشل التحقق من توقيع إثبات ملكية الجهاز.');
    }

    const verifiedSnapshot = acceptedSnapshot as DeviceChallenge | null;
    if (
      !predicateInvoked ||
      !predicateAccepted ||
      !verifiedSnapshot ||
      !matchesIssued(consumed) ||
      consumed.vaultId !== verifiedSnapshot.vaultId ||
      consumed.accountId !== verifiedSnapshot.accountId ||
      consumed.deviceId !== verifiedSnapshot.deviceId ||
      consumed.challenge !== verifiedSnapshot.challenge ||
      consumed.expiresAt !== verifiedSnapshot.expiresAt
    ) {
      throw new HisnError('AUTH_FAILED', 'تحدي إثبات ملكية الجهاز غير معروف أو مستخدم مسبقاً أو لا يطابق هذا الحساب/الجهاز.');
    }

    if (!state.usedDeviceChallenges) {
      state.usedDeviceChallenges = {};
    }
    pruneUsedDeviceChallenges(state.usedDeviceChallenges, nowSec);
    state.usedDeviceChallenges[digest] = proof.expiresAt;

    return proof.deviceId;
  }

  issueToken(
    state: VaultState,
    record: AccountRecord,
    payload: AccountPrivatePayload,
    options?: {
      ttlSeconds?: number;
      /** Authoritative ONLY from real TOTP verification inside the authentication gate */
      mfaVerified?: boolean;
      /** Authoritative ONLY from verified Ed25519 proof-of-possession of an enrolled device key */
      verifiedDeviceId?: string;
    },
  ): { token: string; claims: SessionClaims } {
    const nowSec = Math.floor(Date.now() / 1000);
    const rawTtl = options?.ttlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
    if (typeof rawTtl !== 'number' || !Number.isFinite(rawTtl) || rawTtl <= 0) {
      throw new HisnError('INVALID_INPUT', 'مدة صلاحية رمز الجلسة (ttlSeconds) غير صالحة (يجب أن تكون عدداً موجباً ومحدوداً).');
    }
    const safeTtl = Math.min(Math.max(60, Math.floor(rawTtl)), 86400 * 7);
    const mfa = Boolean(options?.mfaVerified);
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
      mfa,
      ...(mfa ? { mfaAt: nowSec, mfaMethod: 'totp' as const } : {}),
      ...(options?.verifiedDeviceId ? { deviceId: options.verifiedDeviceId } : {}),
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

  parseAndValidate(
    token: string,
    expectedVaultId: string,
    nowSec: number,
    options?: { allowExpired?: boolean },
  ): { bodyB64: string; edSigB64: string; pqSigB64: string; claims: SessionClaims } {
    const [, bodyB64, edSigB64, pqSigB64] = validateTokenFormat(token);
    let rawClaims: unknown;
    try {
      rawClaims = JSON.parse(bytesToUtf8(base64UrlToBytes(bodyB64)));
    } catch {
      throw new HisnError('TOKEN_INVALID', 'محتوى رمز الجلسة تالف.');
    }
    const claims = validateSessionClaims(rawClaims, expectedVaultId, nowSec, options);
    return { bodyB64, edSigB64, pqSigB64, claims };
  }

  verifyHybridSignatures(
    bodyB64: string,
    edSigB64: string,
    pqSigB64: string,
    record: AccountRecord,
  ): boolean {
    const signingInput = utf8ToBytes(`hisn1.${bodyB64}`);
    try {
      const verified = hybridVerify(
        signingInput,
        strictBase64UrlToBytes(edSigB64),
        strictBase64UrlToBytes(pqSigB64),
        strictBase64UrlToBytes(record.publicKeys.ed25519),
        strictBase64UrlToBytes(record.publicKeys.mlDsa87),
      );
      return verified.ed25519 && verified.mlDsa87;
    } catch {
      return false;
    }
  }
}
