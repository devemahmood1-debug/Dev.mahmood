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
  utf8ToBytes,
  uuidV4,
  randomBytes,
  zeroize,
} from '../crypto.ts';
import {
  AccountPrivatePayload,
  AccountRecord,
  HisnError,
  ROLE_PERMISSIONS,
  SessionClaims,
  VaultState,
} from '../types.ts';
import { CRYPTO_KEY_LENGTHS, validateSessionClaims, validateTokenFormat } from '../validation.ts';

export const DEFAULT_TOKEN_TTL_SECONDS = 3600;

export interface DeviceChallenge {
  challengeId: string;
  deviceId: string;
  /** Random 256-bit server-issued nonce, base64url encoded. */
  nonce: string;
  /** Exact UTF-8 message the device must sign with its enrolled Ed25519 private key. */
  message: string;
  /** Unix epoch seconds after which the challenge is no longer accepted. */
  expiresAt: number;
}

export interface DeviceProof {
  deviceId: string;
  challengeId: string;
  /** Base64URL Ed25519 signature over the exact message returned by createDeviceChallenge(). */
  signature: string;
}

interface PendingDeviceChallenge {
  vaultId: string;
  accountId: string;
  deviceId: string;
  nonce: string;
  message: string;
  expiresAt: number;
}

export class SessionEngine {
  private readonly pendingDeviceChallenges = new Map<string, PendingDeviceChallenge>();
  private static readonly MAX_PENDING_DEVICE_CHALLENGES = 1024;
  private static readonly MAX_PENDING_DEVICE_CHALLENGES_PER_ACCOUNT = 16;
  private static readonly DEVICE_CHALLENGE_TTL_SECONDS = 120;

  /**
   * Issues a cryptographically random, short-lived, one-time challenge.
   * Challenges are process-local: after a restart all outstanding proofs expire
   * and the device must request a fresh challenge.
   */
  createDeviceChallenge(
    state: VaultState,
    record: AccountRecord,
    deviceId: string,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): DeviceChallenge {
    for (const [id, pending] of this.pendingDeviceChallenges) {
      if (
        pending.expiresAt <= nowSec ||
        (pending.accountId === record.id && pending.deviceId === deviceId)
      ) {
        this.pendingDeviceChallenges.delete(id);
      }
    }
    const pendingForAccount = [...this.pendingDeviceChallenges.values()].filter(
      (pending) => pending.accountId === record.id,
    ).length;
    if (
      pendingForAccount >= SessionEngine.MAX_PENDING_DEVICE_CHALLENGES_PER_ACCOUNT ||
      this.pendingDeviceChallenges.size >= SessionEngine.MAX_PENDING_DEVICE_CHALLENGES
    ) {
      throw new HisnError(
        'CAPACITY_EXCEEDED',
        'بلغت تحديات الأجهزة المعلّقة الحد الأقصى لهذا الحساب أو لهذه العملية؛ أعد المحاولة بعد انتهاء بعضها.',
      );
    }

    const challengeId = uuidV4();
    const nonce = bytesToBase64Url(randomBytes(32));
    const message = `hisn-device-auth:v2:${state.vaultId}:${record.id}:${deviceId}:${challengeId}:${nonce}`;
    const expiresAt = nowSec + SessionEngine.DEVICE_CHALLENGE_TTL_SECONDS;
    this.pendingDeviceChallenges.set(challengeId, {
      vaultId: state.vaultId,
      accountId: record.id,
      deviceId,
      nonce,
      message,
      expiresAt,
    });
    return { challengeId, deviceId, nonce, message, expiresAt };
  }

  /**
   * Verifies an enrolled device against a server-issued challenge.
   * The challenge is consumed before verification, so even a failed signature cannot be replayed.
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
      typeof proof.challengeId !== 'string' ||
      proof.challengeId.length !== 36 ||
      !/^[0-9a-f-]{36}$/i.test(proof.challengeId) ||
      typeof proof.signature !== 'string'
    ) {
      throw new HisnError('AUTH_FAILED', 'إثبات ملكية الجهاز غير مكتمل؛ اطلب تحدياً جديداً.');
    }
    const pending = this.pendingDeviceChallenges.get(proof.challengeId);
    if (pending) this.pendingDeviceChallenges.delete(proof.challengeId);
    if (
      !pending ||
      pending.expiresAt <= nowSec ||
      pending.vaultId !== state.vaultId ||
      pending.accountId !== record.id ||
      pending.deviceId !== proof.deviceId
    ) {
      throw new HisnError('AUTH_FAILED', 'تحدي الجهاز غير موجود أو منتهي أو سبق استخدامه؛ اطلب تحدياً جديداً.');
    }

    const enrolled = payload.trustedDevices;
    if (!enrolled || !Object.hasOwn(enrolled, proof.deviceId)) {
      throw new HisnError('FORBIDDEN', 'هذا الجهاز غير مسجّل كجهاز موثوق لهذا الحساب.');
    }
    if (
      typeof proof.signature !== 'string' ||
      proof.signature.length !== Math.ceil(CRYPTO_KEY_LENGTHS.ed25519Signature * 4 / 3) ||
      !/^[A-Za-z0-9_-]+$/.test(proof.signature)
    ) {
      throw new HisnError('AUTH_FAILED', 'ترميز توقيع إثبات الجهاز غير صالح.');
    }
    const pubKey = base64UrlToBytes(enrolled[proof.deviceId]);
    const sig = base64UrlToBytes(proof.signature);
    if (
      pubKey.length !== CRYPTO_KEY_LENGTHS.ed25519Public ||
      sig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature
    ) {
      throw new HisnError('AUTH_FAILED', 'مفتاح أو توقيع إثبات الجهاز غير صالح.');
    }
    let valid = false;
    try {
      valid = ed25519.verify(sig, utf8ToBytes(pending.message), pubKey);
    } catch {
      valid = false;
    }
    if (!valid) {
      throw new HisnError('AUTH_FAILED', 'فشل التحقق من توقيع تحدي الجهاز.');
    }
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
      mfa: Boolean(options?.mfaVerified),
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
