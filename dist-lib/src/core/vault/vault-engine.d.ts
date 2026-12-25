/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Vault Engine:
 * Isolated encrypted KV mutations & hybrid post-quantum sealed messaging (X25519 + ML-KEM-1024).
 */
import { AccountPrivatePayload, AccountRecord, SealedMessageBundle } from '../types.ts';
export declare class VaultEngine {
    sealForRecipient(recipient: AccountRecord, plaintextMessage: string): SealedMessageBundle;
    unsealForAccount(record: AccountRecord, payload: AccountPrivatePayload, bundle: SealedMessageBundle): string;
}
