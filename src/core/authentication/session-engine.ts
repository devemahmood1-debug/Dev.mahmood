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

export interface DeviceProof {
  deviceId: string;
  /** Unix epoch seconds used in the signed device challenge */
  timestamp: number;
  /** Base64URL Ed25519 signature over `hisn-device-auth:${vaultId}:${accountId}:${deviceId}:${timestamp}` */
  signature: string;
}

export class SessionEngine {
  /**
   * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device.
   * Never trusts an unsigned deviceId string from the client!
   */
  verifyDeviceProof(
    state: VaultState,
    record: AccountRecord,
    payload: AccountPrivatePayload,
    proof: DeviceProof,
    nowSec: number = Math.floor(Date.now() / 1000),
  ): string {
    if (!proof || typeof proof.deviceId !== 'string' || typeof proof.timestamp !== 'number' || typeof proof.signature !== 'string') {
      throw new HisnError('AUTH_FAILED', 'إثبات ملكية الجهاز غير مكتمل.');
    }
    const enrolled = payload.trustedDevices;
    if (!enrolled || !Object.hasOwn(enrolled, proof.deviceId)) {
      throw new HisnError('FORBIDDEN', 'هذا الجهاز غير مسجّل كجهاز موثوق لهذا الحساب.');
    }
    if (!Number.isInteger(proof.timestamp) || Math.abs(nowSec - proof.timestamp) > 300) {
      throw new HisnError('AUTH_FAILED', 'انتهت صلاحية طابع الزمن لإثبات ملكية الجهاز.');
    }
    const pubKey = base64UrlToBytes(enrolled[proof.deviceId]);
    const sig = base64UrlToBytes(proof.signature);
    if (
      pubKey.length !== CRYPTO_KEY_LENGTHS.ed25519Public ||
      sig.length !== CRYPTO_KEY_LENGTHS.ed25519Signature
    ) {
      throw new HisnError('AUTH_FAILED', 'مفتاح أو توقيع إثبات الجهاز غير صالح.');
    }
    const challenge = utf8ToBytes(`hisn-device-auth:${state.vaultId}:${record.id}:${proof.deviceId}:${proof.timestamp}`);
    let valid = false;
    try {
      valid = ed25519.verify(sig, challenge, pubKey);
    } catch {
      valid = false;
    }
    if (!valid) {
      throw new HisnError('AUTH_FAILED', 'فشل التحقق من توقيع إثبات ملكية الجهاز.');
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
