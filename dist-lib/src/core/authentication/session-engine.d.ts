/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Session Engine:
 * Issues and verifies hybrid-signed (`Ed25519 + ML-DSA-87`) session tokens carrying
 * authoritative `mfa` (true ONLY when TOTP was actually verified) and proof-verified `deviceId`.
 */
import { AccountPrivatePayload, AccountRecord, DeviceChallenge, SessionClaims, StoredDeviceChallenge, VaultState } from '../types.ts';
export declare const DEFAULT_TOKEN_TTL_SECONDS = 3600;
export declare const DEFAULT_DEVICE_CHALLENGE_TTL_SECONDS = 120;
export declare const MAX_DEVICE_CHALLENGE_TTL_SECONDS = 300;
export declare const MIN_DEVICE_CHALLENGE_TTL_SECONDS = 15;
export declare const DEFAULT_MAX_CHALLENGES_PER_ACCOUNT = 16;
export declare const DEFAULT_MAX_CHALLENGES_PER_DEVICE = 8;
export interface MemoryChallengeStoreOptions {
    /** Global maximum number of active unexpired challenges (default: `MAX_USED_DEVICE_CHALLENGES`) */
    maxTotal?: number;
    /** Maximum active unexpired challenges per account (default: 16) */
    maxPerAccount?: number;
    /** Maximum active unexpired challenges per `(accountId, deviceId)` pair (default: 8) */
    maxPerDevice?: number;
}
export interface DeviceProof {
    /** Fresh per-call opaque challenge identifier returned by `issueDeviceChallenge()` */
    challengeId: string;
    deviceId: string;
    /** Single-use exact 32-byte canonical Base64URL CSPRNG challenge returned by `issueDeviceChallenge()` */
    challenge: string;
    /** Unix epoch seconds matching the issued challenge expiry */
    expiresAt: number;
    /** Canonical Base64URL Ed25519 signature over `hisn-device-auth/v3:${vaultId}:${challengeId}:${deviceId}:${challenge}:${expiresAt}` */
    signature: string;
}
/**
 * Storage contract for active (unconsumed) single-use device challenges.
 *
 * BREAKING CHANGE (v0.4.0):
 * - The legacy `consume()`-before-verify path and two-step `peek()` + `consume()` pattern
 *   have been removed to eliminate Challenge DoS and read-then-delete race conditions.
 * - Custom stores MUST implement BOTH `save()` and atomic `consumeIf()`.
 * - `SessionEngine` validates this contract at construction time and throws `INVALID_INPUT`
 *   if a custom store is missing either method.
 * - Public `DeviceChallenge` responses no longer include `accountId`; internal `StoredDeviceChallenge`
 *   retains `accountId` strictly inside the store to bind proofs without enabling username enumeration.
 * - For `MemoryChallengeStore`, challenges exist in process memory ONLY and do NOT persist across restarts.
 */
export interface ChallengeStore {
    /**
     * Persists a newly issued active challenge digest.
     *
     * Security contract:
     * - MUST reject duplicate active digests (never silently overwrite).
     * - MUST NOT evict unexpired entries; fail closed with `CAPACITY_EXCEEDED` when full.
     * - MUST reject invalid or non-safe-integer `issuedAt`/`expiresAt` values.
     */
    save(digest: string, meta: StoredDeviceChallenge): void;
    /**
     * Atomically inspects an unexpired challenge and removes it ONLY IF `predicate(meta)` returns strictly `true`.
     *
     * Security contract:
     * - If missing or expired (`meta.expiresAt <= nowSec`), MUST return `null` without deleting unrelated active entries.
     * - MUST pass a shallow copy (snapshot) of the stored metadata to `predicate(meta)` BEFORE deleting the entry.
     * - If `predicate(meta)` returns `false`, returns a non-boolean, or throws, the challenge MUST remain stored and unconsumed.
     * - If `predicate(meta)` returns `true`, the challenge MUST be removed atomically within the same critical section
     *   so two concurrent callers can NEVER both succeed (and MUST guard against re-entrant modification).
     * - Multi-process or distributed custom stores must enforce this atomicity in their backing store
     *   (e.g., transaction, mutex, or atomic compare-and-delete).
     */
    consumeIf(digest: string, nowSec: number, predicate: (meta: StoredDeviceChallenge) => boolean): StoredDeviceChallenge | null;
}
/**
 * Default in-memory `ChallengeStore`.
 *
 * IMPORTANT: Entries are stored in process memory ONLY and are NOT persisted across restarts.
 * - After a restart, previously issued unconsumed challenges are lost (fail-closed: rejected).
 * - Already-consumed challenges are separately recorded in `VaultState.usedDeviceChallenges`
 *   (persisted by the vault's `StorageAdapter`) to prevent cross-restart replays even when
 *   paired with a custom persistent `ChallengeStore`.
 * - Enforces global, per-account, and per-device active challenge quotas (prunes expired entries first;
 *   unexpired entries are never silently evicted; fails closed with `CAPACITY_EXCEEDED`).
 * - Host applications exposing network challenge endpoints MUST add transport-layer rate limiting.
 */
export declare class MemoryChallengeStore implements ChallengeStore {
    private readonly entries;
    private readonly maxTotal;
    private readonly maxPerAccount;
    private readonly maxPerDevice;
    constructor(options?: MemoryChallengeStoreOptions);
    private prune;
    save(digest: string, meta: StoredDeviceChallenge): void;
    consumeIf(digest: string, nowSec: number, predicate: (meta: StoredDeviceChallenge) => boolean): StoredDeviceChallenge | null;
}
export declare function computeDeviceChallengeDigest(vaultId: string, challengeId: string, accountId: string, deviceId: string, challenge: string, expiresAt: number): string;
export declare function canonicalDeviceProofMessage(vaultId: string, challengeId: string, deviceId: string, challenge: string, expiresAt: number): Uint8Array;
export declare class SessionEngine {
    private readonly challengeStore;
    constructor(challengeStore?: ChallengeStore);
    /**
     * Issues a short-lived, single-use 32-byte CSPRNG challenge internally bound to
     * `(vaultId, challengeId, accountId, deviceId, expiresAt)` without exposing `accountId`
     * in the returned public `DeviceChallenge`.
     * Rejects non-finite or non-positive `ttlSeconds` and invalid `nowSec`.
     * Finite positive `ttlSeconds` values are clamped to `[MIN_DEVICE_CHALLENGE_TTL_SECONDS, MAX_DEVICE_CHALLENGE_TTL_SECONDS]`.
     */
    issueDeviceChallenge(vaultId: string, accountId: string, deviceId: string, ttlSeconds?: number, nowSec?: number, options?: {
        persistInStore?: boolean;
    }): DeviceChallenge;
    /**
     * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device.
     *
     * Ordering & atomic single-use guarantees:
     * 1. Validates `nowSec`, proof structure (including UUID v4 `challengeId`), expiry bounds,
     *    exact 32-byte canonical Base64URL challenge, enrolled device public key, and canonical Ed25519 signature.
     * 2. Computes digest binding `(vaultId, challengeId, record.id, deviceId, challenge, expiresAt)` so proofs
     *    cannot be transferred across accounts, vaults, or devices even though `accountId` is omitted publicly.
     * 3. Rejects digests already recorded in persisted `state.usedDeviceChallenges` and fails closed on
     *    `CAPACITY_EXCEEDED` BEFORE touching the active challenge store.
     * 4. Calls `challengeStore.consumeIf(digest, nowSec, predicate)` as a SINGLE atomic operation where
     *    both metadata binding (including internal `meta.accountId === record.id`) AND Ed25519 signature verification
     *    run inside `predicate` BEFORE removal. Invalid signatures leave valid challenges unconsumed.
     * 5. Double-checks post-conditions to fail closed against misbehaving custom `ChallengeStore` implementations.
     * 6. Records the consumed digest in `state.usedDeviceChallenges` (expiration-only pruning; fails closed if full).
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
