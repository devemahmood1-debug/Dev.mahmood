/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { AccountPublicKeys, CipherEnvelope, SessionClaims, VaultState } from './types.ts';
export declare const MAX_TOKEN_BYTES: number;
export declare const MAX_TOKEN_TTL_SECONDS: number;
export declare const MAX_REVOKED_TOKENS = 10000;
export declare const MAX_ACCOUNTS_COUNT = 50000;
export declare const MAX_AUDIT_ENTRIES = 100000;
export declare const CRYPTO_KEY_LENGTHS: {
    readonly ed25519Public: 32;
    readonly ed25519Signature: 64;
    readonly x25519Public: 32;
    readonly mlDsa87Public: 2592;
    readonly mlDsa87Signature: 4627;
    readonly mlKem1024Public: 1568;
    readonly mlKem1024Ciphertext: 1568;
    readonly aesGcmSivNonce: 12;
    readonly xchachaNonce: 24;
};
export declare function validatePublicKeyLengths(keys: AccountPublicKeys, label?: string): void;
export declare function validateSignatureLengths(ed25519Sig: Uint8Array, mlDsa87Sig: Uint8Array): void;
export declare function validateCipherEnvelopeShape(env: unknown, label?: string): asserts env is CipherEnvelope;
export declare function validateTokenFormat(token: unknown): [string, string, string, string];
export declare function validateSessionClaims(claims: unknown, expectedVaultId: string, nowSec: number, options?: {
    allowExpired?: boolean;
}): SessionClaims;
/**
 * Strictly validates the full structure of a loaded or imported `VaultState` (`hisn-vault/v3`)
 * before trusting it in memory or overwriting storage.
 */
export declare function validateVaultStateSchema(raw: unknown): asserts raw is VaultState;
export declare function pruneRevokedTokens(revoked: Record<string, number>, nowSec: number): void;
