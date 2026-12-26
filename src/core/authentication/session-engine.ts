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
  /** Single-use 32-byte CSPRNG challenge returned by `issueDeviceChallenge()` */
  challenge: string;
  /** Unix epoch seconds matching the issued challenge expiry */
  expiresAt: number;
  /** Base64URL Ed25519 signature over `hisn-device-auth/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}` */
  signature: string;
}

export interface ChallengeStore {
  save(digest: string, meta: DeviceChallenge): void;
  consume(digest: string, nowSec: number): DeviceChallenge | null;
}

export class MemoryChallengeStore implements ChallengeStore {
  private readonly entries = new Map<string, DeviceChallenge>();

  private prune(nowSec: number): void {
    for (const [k, v] of this.entries.entries()) {
      if (v.expiresAt <= nowSec) {
        this.entries.delete(k);
      }
    }
  }

  save(digest: string, meta: DeviceChallenge): void {
    const nowSec = Math.floor(Date.now() / 1000);
    this.prune(nowSec);
    if (this.entries.size >= MAX_USED_DEVICE_CHALLENGES) {
      throw new HisnError('CAPACITY_EXCEEDED', 'سجل تحديات الأجهزة النشطة ممتلئ مؤقتاً. حاول بعد قليل.');
    }
    this.entries.set(digest, { ...meta });
  }

  consume(digest: string, nowSec: number): DeviceChallenge | null {
    this.prune(nowSec);
    const meta = this.entries.get(digest);
    if (!meta) return null;
    this.entries.delete(digest);
    if (meta.expiresAt <= nowSec) return null;
    return meta;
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
    this.challengeStore = challengeStore ?? new MemoryChallengeStore();
  }

  /**
   * Issues a short-lived, single-use CSPRNG challenge bound to `(vaultId, accountId, deviceId, expiresAt)`.
   */
  issueDeviceChallenge(
    vaultId: string,
    accountId: string,
    deviceId: string,
    ttlSeconds: number = DEFAULT_DEVICE_CHALLENGE_TTL_SECONDS,
    nowSec: number = Math.floor(Date.now() / 1000),
    options?: { persistInStore?: boolean },
  ): DeviceChallenge {
    const safeTtl = Math.min(
      Math.max(MIN_DEVICE_CHALLENGE_TTL_SECONDS, Math.floor(ttlSeconds)),
      MAX_DEVICE_CHALLENGE_TTL_SECONDS,
    );
    const challenge = bytesToBase64Url(randomBytes(32));
    const expiresAt = nowSec + safeTtl;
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
   * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device
   * AND consumes the issued single-use challenge atomically (blocking replays both in-memory and across restarts
   * via `state.usedDeviceChallenges`).
   */
  verifyDeviceProof(
    state: VaultState,
    record: AccountRecord,
    payload: AccountPrivatePayload,
    proof: DeviceProof,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): string {
    if (
      !proof ||
      typeof proof.deviceId !== 'string' ||
      typeof proof.challenge !== 'string' ||
      typeof proof.expiresAt !== 'number' ||
      typeof proof.signature !== 'string'
    ) {
      throw new HisnError('AUTH_FAILED', 'إثبات ملكية الجهاز غير مكتمل أو يفتقد إلى تحدي الاستخدام الواحد (challenge).');
    }
    if (!Number.isInteger(proof.expiresAt) || proof.expiresAt <= nowSec) {
      throw new HisnError('AUTH_FAILED', 'انتهت صلاحية تحدي إثبات ملكية الجهاز.');
    }
    if (proof.expiresAt - nowSec > MAX_DEVICE_CHALLENGE_TTL_SECONDS + 5) {
      throw new HisnError('AUTH_FAILED', 'مدة صلاحية تحدي الجهاز تتجاوز الحد المسموح.');
    }
    let challengeBytes: Uint8Array;
    try {
      challengeBytes = base64UrlToBytes(proof.challenge);
    } catch {
      throw new HisnError('AUTH_FAILED', 'ترميز تحدي الجهاز غير صالح.');
    }
    if (challengeBytes.length < 32) {
      throw new HisnError('AUTH_FAILED', 'طول تحدي الجهاز أقل من الحد الآمن (32 بايت).');
    }

    const enrolled = payload.trustedDevices;
    if (!enrolled || !Object.hasOwn(enrolled, proof.deviceId)) {
      throw new HisnError('FORBIDDEN', 'هذا الجهاز غير مسجّل كجهاز موثوق لهذا الحساب.');
    }

    const pubKey = base64UrlToBytes(enrolled[proof.deviceId]);
    const sig = base64UrlToBytes(proof.signature);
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

    const issued = this.challengeStore.consume(digest, nowSec);
    if (
      !issued ||
      issued.vaultId !== state.vaultId ||
      issued.accountId !== record.id ||
      issued.deviceId !== proof.deviceId ||
      issued.expiresAt !== proof.expiresAt
    ) {
      throw new HisnError('AUTH_FAILED', 'تحدي إثبات ملكية الجهاز غير معروف أو مستخدم مسبقاً أو لا يطابق هذا الحساب/الجهاز.');
    }

    const message = canonicalDeviceProofMessage(
      state.vaultId,
      record.id,
      proof.deviceId,
      proof.challenge,
      proof.expiresAt,
    );
    let valid = false;
    try {
      valid = ed25519.verify(sig, message, pubKey);
    } catch {
      valid = false;
    }
    if (!valid) {
      throw new HisnError('AUTH_FAILED', 'فشل التحقق من توقيع إثبات ملكية الجهاز.');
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
    const safeTtl = Math.min(Math.max(60, Math.floor(options?.ttlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS)), 86400 * 7);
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
    const verified = hybridVerify(
      signingInput,
      base64UrlToBytes(edSigB64),
      base64UrlToBytes(pqSigB64),
      base64UrlToBytes(record.publicKeys.ed25519),
      base64UrlToBytes(record.publicKeys.mlDsa87),
    );
    return verified.ed25519 && verified.mlDsa87;
  }
}
