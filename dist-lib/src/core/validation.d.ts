/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { AccountPrivatePayload, AccountPublicKeys, CipherEnvelope, SessionClaims, VaultState } from './types.ts';
export declare const MAX_VAULT_FILE_BYTES: number;
export declare const MAX_TOKEN_BYTES: number;
export declare const MAX_TOKEN_TTL_SECONDS: number;
export declare const MAX_REVOKED_TOKENS = 10000;
export declare const MAX_USED_APPROVALS = 10000;
export declare const MAX_USED_DEVICE_CHALLENGES = 10000;
export declare const MAX_ACCOUNTS_COUNT = 50000;
export declare const MAX_AUDIT_ENTRIES = 100000;
export declare const CRYPTO_KEY_LENGTHS: Readonly<{
    readonly ed25519Public: 32;
    readonly ed25519Secret: 32;
    readonly ed25519Signature: 64;
    readonly x25519Public: 32;
    readonly x25519Secret: 32;
    readonly mlDsa87Public: 2592;
    readonly mlDsa87Secret: 4896;
    readonly mlDsa87Signature: 4627;
    readonly mlKem1024Public: 1568;
    readonly mlKem1024Secret: 3168;
    readonly mlKem1024Ciphertext: 1568;
    readonly aesGcmSivNonce: 12;
    readonly xchachaNonce: 24;
}>;
export declare function validatePublicKeyLengths(keys: AccountPublicKeys, label?: string): void;
export declare function validateSignatureLengths(ed25519Sig: Uint8Array, mlDsa87Sig: Uint8Array): void;
export declare function validateCipherEnvelopeShape(env: unknown, label?: string): asserts env is CipherEnvelope;
/**
 * Strictly validates every field, type, size bound, and cryptographic key length
 * of a decrypted `AccountPrivatePayload` before trusting it in memory.
 */
export declare function validateAccountPrivatePayloadSchema(raw: unknown, expected: {
    accountId: string;
    username: string;
    vaultId: string;
    publicKeys: AccountPublicKeys;
}): asserts raw is AccountPrivatePayload;
export declare function validateTokenFormat(token: unknown): [string, string, string, string];
export declare function validateSessionClaims(claims: unknown, expectedVaultId: string, nowSec: number, options?: {
    allowExpired?: boolean;
}): SessionClaims;
/**
 * Strictly validates the full structure of a loaded or imported `VaultState` (`hisn-vault/v3`)
 * before trusting it in memory or overwriting storage.
 */
export declare function validateVaultStateSchema(raw: unknown): asserts raw is VaultState;
/**
 * Safe expiration-only revocation pruning.
 * Policy:
 * - Expired entries (`exp <= nowSec`) are always safe to prune because `verifyToken()` rejects expired tokens.
 * - Unexpired entries are NEVER silently evicted! If adding a new entry would exceed `MAX_REVOKED_TOKENS`,
 *   this function fails closed with `CAPACITY_EXCEEDED` (instructing the caller to bump `tokenVersion`).
 */
export declare function pruneRevokedTokens(revoked: Record<string, number>, nowSec: number, options?: {
    reserveSlot?: boolean;
}): void;
export declare function pruneUsedApprovals(used: Record<string, number>, nowSec: number): void;
export declare function pruneUsedDeviceChallenges(used: Record<string, number>, nowSec: number): void;
export declare function validateBackupBundleSchema(bundle: unknown): void;
