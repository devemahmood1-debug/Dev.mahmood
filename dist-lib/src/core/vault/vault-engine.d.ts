/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Vault Engine:
 * Isolated encrypted KV mutations & hybrid post-quantum sealed messaging (X25519 + ML-KEM-1024).
 */
import { AccountPrivatePayload, AccountRecord, SealedMessageBundle, SealedMessageBundleV1, SealedMessageBundleV2, UnsealResult } from '../types.ts';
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
export declare class VaultEngine {
    /**
     * Legacy v1 unsigned sealing (`hisn-pq-sealed/v1`). Preserved for backwards compatibility.
     * For new integrations prefer `sealForRecipientV2()`.
     */
    sealForRecipient(recipient: AccountRecord, plaintextMessage: string): SealedMessageBundleV1;
    /**
     * Transcript-bound v2 hybrid post-quantum sealing (`hisn-pq-sealed/v2`).
     * Binds `ephX || ctKEM || pkX || pkKEM || recipientId || senderId?` into HKDF-SHA512.
     * When `sender` is supplied, attaches a hybrid Ed25519 + ML-DSA-87 sender signature
     * binding recipient, sender, KEM transcript, ciphertext envelope, and timestamp.
     */
    sealForRecipientV2(recipient: AccountRecord, plaintextMessage: string, sender?: SealedSenderIdentity): SealedMessageBundleV2;
    unsealWithMetadata(record: AccountRecord, payload: AccountPrivatePayload, bundle: SealedMessageBundle, lookupSenderKeys?: (senderId: string) => KnownSenderPublicKeys | null): UnsealResult;
    unsealForAccount(record: AccountRecord, payload: AccountPrivatePayload, bundle: SealedMessageBundle, lookupSenderKeys?: (senderId: string) => KnownSenderPublicKeys | null): string;
}
