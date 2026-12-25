/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Key Management Engine:
 * Handles DEK wrapping/unwrapping via Argon2id + HKDF-SHA512 and recovery keys.
 */
import { AccountPrivatePayload, AccountRecord, CipherEnvelope, CipherSuiteId, KdfProfileId, KeyWrapRecord, RecoveryWrapRecord, VaultState } from '../types.ts';
export declare function dekWrapAad(accountId: string, purpose: 'password' | 'recovery'): string;
export declare function payloadAad(accountId: string): string;
export declare class KeyManager {
    buildPasswordWrap(dek: Uint8Array, password: string, accountId: string, kdfProfile: KdfProfileId, suite: CipherSuiteId): Promise<KeyWrapRecord>;
    buildRecoveryWrap(dek: Uint8Array, rawRecoveryBytes: Uint8Array, accountId: string, suite: CipherSuiteId): RecoveryWrapRecord;
    encryptPayload(dek: Uint8Array, payload: AccountPrivatePayload, accountId: string, suite: CipherSuiteId): CipherEnvelope;
    decryptAndVerifyPayload(state: VaultState, dek: Uint8Array, record: AccountRecord): AccountPrivatePayload;
    unwrapDekWithPassword(record: AccountRecord, password: string): Promise<Uint8Array | null>;
}
