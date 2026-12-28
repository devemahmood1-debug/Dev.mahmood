/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Key Management Engine:
 * Handles DEK wrapping/unwrapping via Argon2id + HKDF-SHA512 and recovery keys.
 */

import {
  KDF_PROFILES,
  assertValidKdfParams,
  base64UrlToBytes,
  bytesToBase64Url,
  constantTimeEqual,
  decryptEnvelope,
  deriveDekSubkeys,
  derivePasswordKeys,
  encryptEnvelope,
  expandDomainKeys,
  randomBytes,
  utf8ToBytes,
  bytesToUtf8,
  zeroize,
} from '../crypto.ts';
import {
  AccountPrivatePayload,
  AccountRecord,
  CipherEnvelope,
  CipherSuiteId,
  HisnError,
  KdfProfileId,
  KeyWrapRecord,
  RecoveryWrapRecord,
  VaultState,
} from '../types.ts';
import { publicKeysEqual } from '../identity/identity-validator.ts';
import { validateAccountPrivatePayloadSchema } from '../validation.ts';

export function dekWrapAad(accountId: string, purpose: 'password' | 'recovery'): string {
  return `dek-wrap:${accountId}:${purpose}`;
}

export function payloadAad(accountId: string): string {
  return `account-payload:${accountId}`;
}

export class KeyManager {
  async buildPasswordWrap(
    dek: Uint8Array,
    password: string,
    accountId: string,
    kdfProfile: KdfProfileId,
    suite: CipherSuiteId,
  ): Promise<KeyWrapRecord> {
    const kdf = KDF_PROFILES[kdfProfile];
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
          profile: kdfProfile,
        },
        authVerifier: bytesToBase64Url(derived.authVerifier),
        wrappedDek,
      };
    } finally {
      zeroize(derived.aesSivKey, derived.xchachaKey, derived.authVerifier, salt);
    }
  }

  buildRecoveryWrap(
    dek: Uint8Array,
    rawRecoveryBytes: Uint8Array,
    accountId: string,
    suite: CipherSuiteId,
  ): RecoveryWrapRecord {
    const salt = randomBytes(32);
    const derived = expandDomainKeys(rawRecoveryBytes, salt, `recovery:${accountId}`);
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

  encryptPayload(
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

  decryptAndVerifyPayload(state: VaultState, dek: Uint8Array, record: AccountRecord): AccountPrivatePayload {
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

  async unwrapDekWithPassword(record: AccountRecord, password: string): Promise<Uint8Array | null> {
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
}
