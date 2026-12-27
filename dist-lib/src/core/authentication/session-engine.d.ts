/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Session Engine:
 * Issues and verifies hybrid-signed (`Ed25519 + ML-DSA-87`) session tokens carrying
 * authoritative `mfa` (true ONLY when TOTP was actually verified) and proof-verified `deviceId`.
 */
import { AccountPrivatePayload, AccountRecord, DeviceChallenge, SessionClaims, VaultState } from '../types.ts';
export declare const DEFAULT_TOKEN_TTL_SECONDS = 3600;
export declare const DEFAULT_DEVICE_CHALLENGE_TTL_SECONDS = 120;
export declare const MAX_DEVICE_CHALLENGE_TTL_SECONDS = 300;
export declare const MIN_DEVICE_CHALLENGE_TTL_SECONDS = 15;
export interface DeviceProof {
    deviceId: string;
    /** Single-use exact 32-byte canonical Base64URL CSPRNG challenge returned by `issueDeviceChallenge()` */
    challenge: string;
    /** Unix epoch seconds matching the issued challenge expiry */
    expiresAt: number;
    /** Canonical Base64URL Ed25519 signature over `hisn-device-auth/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}` */
    signature: string;
}
/**
 * Storage contract for active (unconsumed) single-use device challenges.
 *
 * Security note:
 * - Implementing the optional `peek()` method enables `SessionEngine.verifyDeviceProof()`
 *   to verify bindings and the Ed25519 signature BEFORE consuming the challenge,
 *   preventing an invalid signature from burning a legitimate user's active challenge.
 * - Custom stores without `peek()` remain supported for backward compatibility,
 *   falling back to consume-before-verify.
 * - For `MemoryChallengeStore`, challenges exist in memory only and do NOT persist across restarts.
 */
export interface ChallengeStore {
    save(digest: string, meta: DeviceChallenge): void;
    /** Optional non-destructive read of an unexpired challenge (enables verify-before-consume). */
    peek?(digest: string, nowSec: number): DeviceChallenge | null;
    /** Atomically returns and removes an unexpired challenge, or returns `null` if missing/expired/used. */
    consume(digest: string, nowSec: number): DeviceChallenge | null;
}
/**
 * Default in-memory `ChallengeStore`.
 *
 * IMPORTANT: Entries are stored in process memory ONLY and are NOT persisted across restarts.
 * - After a restart, previously issued unconsumed challenges are lost (fail-closed: rejected).
 * - Already-consumed challenges are separately recorded in `VaultState.usedDeviceChallenges`
 *   (persisted by the vault's `StorageAdapter`) to prevent cross-restart replays even when
 *   paired with a custom persistent `ChallengeStore`.
 * - Unexpired entries are never silently evicted; when full, `save()` fails closed with `CAPACITY_EXCEEDED`.
 */
export declare class MemoryChallengeStore implements ChallengeStore {
    private readonly entries;
    private prune;
    save(digest: string, meta: DeviceChallenge): void;
    peek(digest: string, nowSec: number): DeviceChallenge | null;
    consume(digest: string, nowSec: number): DeviceChallenge | null;
}
export declare function computeDeviceChallengeDigest(vaultId: string, accountId: string, deviceId: string, challenge: string, expiresAt: number): string;
export declare function canonicalDeviceProofMessage(vaultId: string, accountId: string, deviceId: string, challenge: string, expiresAt: number): Uint8Array;
export declare class SessionEngine {
    private readonly challengeStore;
    constructor(challengeStore?: ChallengeStore);
    /**
     * Issues a short-lived, single-use 32-byte CSPRNG challenge bound to `(vaultId, accountId, deviceId, expiresAt)`.
     * Rejects non-finite or non-positive `ttlSeconds` and invalid `nowSec`.
     * Finite positive `ttlSeconds` values are clamped to `[MIN_DEVICE_CHALLENGE_TTL_SECONDS, MAX_DEVICE_CHALLENGE_TTL_SECONDS]`.
     */
    issueDeviceChallenge(vaultId: string, accountId: string, deviceId: string, ttlSeconds?: number, nowSec?: number, options?: {
        persistInStore?: boolean;
    }): DeviceChallenge;
    /**
     * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device.
     *
     * Ordering & replay guarantees:
     * 1. Validates `nowSec`, proof structure, expiry bounds, exact 32-byte canonical Base64URL challenge,
     *    enrolled device public key, and canonical Base64URL Ed25519 signature.
     * 2. Rejects digests already recorded in persisted `state.usedDeviceChallenges`.
     * 3. When the configured `ChallengeStore` implements `peek()`, checks metadata binding AND verifies
     *    the Ed25519 signature BEFORE calling `consume()`, preventing an invalid signature from burning
     *    a legitimate user's active challenge (DoS).
     * 4. Atomically consumes the single-use challenge from the `ChallengeStore` and records its digest
     *    in `state.usedDeviceChallenges` (expiration-only pruning; fails closed if full).
     *    (Note: `MemoryChallengeStore` itself is in-memory only; cross-restart replay protection of
     *    consumed challenges relies on persisting `state.usedDeviceChallenges` via the `StorageAdapter`.)
     */
    verifyDeviceProof(state: VaultState, record: AccountRecord, payload: AccountPrivatePayload, proof: DeviceProof, nowSec?: number): string;
    issueToken(state: VaultState, record: AccountRecord, payload: AccountPrivatePayload, options?: {
        ttlSeconds?: number;
        /** Authoritative ONLY from real TOTP verification inside the authentication gate */
        mfaVerified?: boolean;
        /** Authoritative ONLY from verified Ed25519 proof-of-possession of an enrolled device key */
        verifiedDeviceId?: string;
    }): {
        token: string;
        claims: SessionClaims;
    };
    parseAndValidate(token: string, expectedVaultId: string, nowSec: number, options?: {
        allowExpired?: boolean;
    }): {
        bodyB64: string;
        edSigB64: string;
        pqSigB64: string;
        claims: SessionClaims;
    };
    verifyHybridSignatures(bodyB64: string, edSigB64: string, pqSigB64: string, record: AccountRecord): boolean;
}
