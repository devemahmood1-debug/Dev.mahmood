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
  hybridKemDecapsulateV2,
  hybridKemEncapsulate,
  hybridKemEncapsulateV2,
  hybridSign,
  hybridVerify,
  lengthPrefixedConcat,
  strictBase64UrlToBytes,
  utf8ToBytes,
  zeroize,
} from '../crypto.ts';
import {
  AccountPrivatePayload,
  AccountRecord,
  HisnError,
  SealedMessageBundle,
  SealedMessageBundleV1,
  SealedMessageBundleV2,
  UnsealResult,
} from '../types.ts';

export interface SealedSenderIdentity {
  id: string;
  username: string;
  ed25519Secret: Uint8Array;
  mlDsa87Secret: Uint8Array;
}

export interface KnownSenderPublicKeys {
  ed25519: string;
  mlDsa87: string;
}

function buildSealV2SignatureBytes(bundle: Omit<SealedMessageBundleV2, 'senderSignature'>, senderId: string, senderUsername: string): Uint8Array {
  return lengthPrefixedConcat([
    utf8ToBytes('hisn-pq-sealed/v2/sender-sig'),
    utf8ToBytes(bundle.recipientId),
    utf8ToBytes(bundle.recipientUsername),
    utf8ToBytes(senderId),
    utf8ToBytes(senderUsername),
    utf8ToBytes(bundle.ephemeralX25519Public),
    utf8ToBytes(bundle.mlKem1024Ciphertext),
    utf8ToBytes(bundle.envelope.suite),
    utf8ToBytes(bundle.envelope.nInner ?? ''),
    utf8ToBytes(bundle.envelope.nOuter),
    utf8ToBytes(bundle.envelope.ct),
    utf8ToBytes(bundle.createdAt),
  ]);
}

function buildSealV2Aad(recipientId: string, senderId: string | null, ephPubB64: string, kemCtB64: string): string {
  return `pq-seal-v2:${recipientId}:${senderId ?? 'unsigned'}:${ephPubB64}:${kemCtB64}`;
}

export class VaultEngine {
  /**
   * Legacy v1 unsigned sealing (`hisn-pq-sealed/v1`). Preserved for backwards compatibility.
   * For new integrations prefer `sealForRecipientV2()`.
   */
  sealForRecipient(recipient: AccountRecord, plaintextMessage: string): SealedMessageBundleV1 {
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

  /**
   * Transcript-bound v2 hybrid post-quantum sealing (`hisn-pq-sealed/v2`).
   * Binds `ephX || ctKEM || pkX || pkKEM || recipientId || senderId?` into HKDF-SHA512.
   * When `sender` is supplied, attaches a hybrid Ed25519 + ML-DSA-87 sender signature
   * binding recipient, sender, KEM transcript, ciphertext envelope, and timestamp.
   */
  sealForRecipientV2(
    recipient: AccountRecord,
    plaintextMessage: string,
    sender?: SealedSenderIdentity,
  ): SealedMessageBundleV2 {
    const enc = hybridKemEncapsulateV2(
      strictBase64UrlToBytes(recipient.publicKeys.x25519),
      strictBase64UrlToBytes(recipient.publicKeys.mlKem1024),
      { recipientId: recipient.id, senderId: sender?.id ?? null },
    );
    const msgBytes = utf8ToBytes(plaintextMessage);
    const ephPubB64 = bytesToBase64Url(enc.ephemeralX25519Public);
    const kemCtB64 = bytesToBase64Url(enc.mlKem1024Ciphertext);
    const createdAt = new Date().toISOString();
    try {
      const envelope = encryptEnvelope(
        msgBytes,
        enc.keys,
        buildSealV2Aad(recipient.id, sender?.id ?? null, ephPubB64, kemCtB64),
        'cascade-aes256gcmsiv-xchacha20poly1305',
      );
      const base: Omit<SealedMessageBundleV2, 'senderSignature'> = {
        schema: 'hisn-pq-sealed/v2',
        recipientUsername: recipient.username,
        recipientId: recipient.id,
        ephemeralX25519Public: ephPubB64,
        mlKem1024Ciphertext: kemCtB64,
        envelope,
        createdAt,
      };
      if (!sender) {
        return base;
      }
      const sigPayload = buildSealV2SignatureBytes(base, sender.id, sender.username);
      const sigs = hybridSign(sigPayload, sender.ed25519Secret, sender.mlDsa87Secret);
      return {
        ...base,
        senderSignature: {
          senderId: sender.id,
          senderUsername: sender.username,
          ed25519Sig: bytesToBase64Url(sigs.ed25519Sig),
          mlDsa87Sig: bytesToBase64Url(sigs.mlDsa87Sig),
        },
      };
    } finally {
      zeroize(enc.keys.aesSivKey, enc.keys.xchachaKey, msgBytes);
    }
  }

  unsealWithMetadata(
    record: AccountRecord,
    payload: AccountPrivatePayload,
    bundle: SealedMessageBundle,
    lookupSenderKeys?: (senderId: string) => KnownSenderPublicKeys | null,
  ): UnsealResult {
    if (!bundle || (bundle.schema !== 'hisn-pq-sealed/v1' && bundle.schema !== 'hisn-pq-sealed/v2')) {
      throw new HisnError('CRYPTO_INTEGRITY', 'صيغة الرسالة المختومة غير صالحة.');
    }
    if (record.id !== bundle.recipientId) {
      throw new HisnError('AUTH_FAILED', 'هذه الرسالة ليست مشفرة لهذا الحساب.');
    }

    const xSecret = strictBase64UrlToBytes(payload.x25519SecretKey);
    const pqSecret = strictBase64UrlToBytes(payload.mlKem1024SecretKey);
    let ephPublic: Uint8Array | null = null;
    let kemCt: Uint8Array | null = null;
    let pkX: Uint8Array | null = null;
    let pkKem: Uint8Array | null = null;
    let plainBytes: Uint8Array | null = null;
    let derived: { aesSivKey: Uint8Array; xchachaKey: Uint8Array } | null = null;

    try {
      ephPublic = strictBase64UrlToBytes(bundle.ephemeralX25519Public);
      kemCt = strictBase64UrlToBytes(bundle.mlKem1024Ciphertext);

      if (bundle.schema === 'hisn-pq-sealed/v1') {
        derived = hybridKemDecapsulate(ephPublic, kemCt, xSecret, pqSecret);
        plainBytes = decryptEnvelope(bundle.envelope, derived, `pq-seal:${record.id}`);
        return {
          message: bytesToUtf8(plainBytes),
          schema: 'hisn-pq-sealed/v1',
          senderVerified: false,
          senderId: null,
          senderUsername: null,
        };
      }

      // v2: verify optional hybrid sender signature BEFORE trusting sender identity
      let senderId: string | null = null;
      let senderUsername: string | null = null;
      let senderVerified = false;
      if (bundle.senderSignature !== undefined) {
        const sig = bundle.senderSignature;
        if (
          !sig ||
          typeof sig.senderId !== 'string' ||
          !sig.senderId ||
          typeof sig.senderUsername !== 'string' ||
          !sig.senderUsername ||
          typeof sig.ed25519Sig !== 'string' ||
          typeof sig.mlDsa87Sig !== 'string'
        ) {
          throw new HisnError('CRYPTO_INTEGRITY', 'بيانات توقيع المرسِل داخل الرسالة المختومة تالفة.');
        }
        if (!lookupSenderKeys) {
          throw new HisnError('CRYPTO_INTEGRITY', 'يتطلب التحقق من الرسالة الموقّعة (v2) مفاتيح المرسِل العامة.');
        }
        const senderKeys = lookupSenderKeys(sig.senderId);
        if (!senderKeys) {
          throw new HisnError('CRYPTO_INTEGRITY', 'مفاتيح المرسِل العامة غير موجودة للتحقق من توقيع الرسالة المختومة.');
        }
        const { senderSignature: _omit, ...base } = bundle;
        const sigPayload = buildSealV2SignatureBytes(base, sig.senderId, sig.senderUsername);
        const check = hybridVerify(
          sigPayload,
          strictBase64UrlToBytes(sig.ed25519Sig),
          strictBase64UrlToBytes(sig.mlDsa87Sig),
          strictBase64UrlToBytes(senderKeys.ed25519),
          strictBase64UrlToBytes(senderKeys.mlDsa87),
        );
        if (!check.ed25519 || !check.mlDsa87) {
          throw new HisnError('CRYPTO_INTEGRITY', 'فشل التحقق من التوقيع الهجين للمرسِل (Ed25519 + ML-DSA-87) على الرسالة المختومة.');
        }
        senderId = sig.senderId;
        senderUsername = sig.senderUsername;
        senderVerified = true;
      }

      pkX = strictBase64UrlToBytes(record.publicKeys.x25519);
      pkKem = strictBase64UrlToBytes(record.publicKeys.mlKem1024);
      derived = hybridKemDecapsulateV2(ephPublic, kemCt, xSecret, pqSecret, pkX, pkKem, {
        recipientId: record.id,
        senderId,
      });
      plainBytes = decryptEnvelope(
        bundle.envelope,
        derived,
        buildSealV2Aad(record.id, senderId, bundle.ephemeralX25519Public, bundle.mlKem1024Ciphertext),
      );
      return {
        message: bytesToUtf8(plainBytes),
        schema: 'hisn-pq-sealed/v2',
        senderVerified,
        senderId,
        senderUsername,
      };
    } catch (err) {
      if (err instanceof HisnError) throw err;
      throw new HisnError('CRYPTO_INTEGRITY', 'تعذر فك ختم الرسالة المشفّرة.');
    } finally {
      zeroize(xSecret, pqSecret, ephPublic, kemCt, pkX, pkKem, plainBytes, derived?.aesSivKey, derived?.xchachaKey);
    }
  }

  unsealForAccount(
    record: AccountRecord,
    payload: AccountPrivatePayload,
    bundle: SealedMessageBundle,
    lookupSenderKeys?: (senderId: string) => KnownSenderPublicKeys | null,
  ): string {
    return this.unsealWithMetadata(record, payload, bundle, lookupSenderKeys).message;
  }
}
