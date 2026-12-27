/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Vault Engine:
 * Isolated encrypted KV mutations & hybrid post-quantum sealed messaging (X25519 + ML-KEM-1024).
 */

import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToUtf8,
  decryptEnvelope,
  encryptEnvelope,
  hybridKemDecapsulate,
  hybridKemEncapsulate,
  strictBase64UrlToBytes,
  utf8ToBytes,
  zeroize,
} from '../crypto.ts';
import { AccountPrivatePayload, AccountRecord, HisnError, SealedMessageBundle } from '../types.ts';

export class VaultEngine {
  sealForRecipient(recipient: AccountRecord, plaintextMessage: string): SealedMessageBundle {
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
      return {
        schema: 'hisn-pq-sealed/v1',
        recipientUsername: recipient.username,
        recipientId: recipient.id,
        ephemeralX25519Public: bytesToBase64Url(enc.ephemeralX25519Public),
        mlKem1024Ciphertext: bytesToBase64Url(enc.mlKem1024Ciphertext),
        envelope,
        createdAt: new Date().toISOString(),
      };
    } finally {
      zeroize(enc.keys.aesSivKey, enc.keys.xchachaKey, msgBytes);
    }
  }

  unsealForAccount(record: AccountRecord, payload: AccountPrivatePayload, bundle: SealedMessageBundle): string {
    if (!bundle || bundle.schema !== 'hisn-pq-sealed/v1') {
      throw new HisnError('CRYPTO_INTEGRITY', 'صيغة الرسالة المختومة غير صالحة.');
    }
    if (record.id !== bundle.recipientId) {
      throw new HisnError('AUTH_FAILED', 'هذه الرسالة ليست مشفرة لهذا الحساب.');
    }
    const xSecret = base64UrlToBytes(payload.x25519SecretKey);
    const pqSecret = base64UrlToBytes(payload.mlKem1024SecretKey);
    let ephPublic: Uint8Array | null = null;
    let kemCt: Uint8Array | null = null;
    let plainBytes: Uint8Array | null = null;
    let derived: { aesSivKey: Uint8Array; xchachaKey: Uint8Array } | null = null;
    try {
      ephPublic = strictBase64UrlToBytes(bundle.ephemeralX25519Public);
      kemCt = strictBase64UrlToBytes(bundle.mlKem1024Ciphertext);
      derived = hybridKemDecapsulate(ephPublic, kemCt, xSecret, pqSecret);
      plainBytes = decryptEnvelope(bundle.envelope, derived, `pq-seal:${record.id}`);
      return bytesToUtf8(plainBytes);
    } catch (err) {
      if (err instanceof HisnError) throw err;
      throw new HisnError('CRYPTO_INTEGRITY', 'تعذر فك ختم الرسالة المشفّرة.');
    } finally {
      zeroize(xSecret, pqSecret, ephPublic, kemCt, plainBytes, derived?.aesSivKey, derived?.xchachaKey);
    }
  }
}
