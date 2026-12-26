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
    /** Single-use 32-byte CSPRNG challenge returned by `issueDeviceChallenge()` */
    challenge: string;
    /** Unix epoch seconds matching the issued challenge expiry */
    expiresAt: number;
    /** Base64URL Ed25519 signature over `hisn-device-auth/v2:${vaultId}:${accountId}:${deviceId}:${challenge}:${expiresAt}` */
    signature: string;
}
export interface ChallengeStore {
    save(digest: string, meta: DeviceChallenge): void;
    consume(digest: string, nowSec: number): DeviceChallenge | null;
}
export declare class MemoryChallengeStore implements ChallengeStore {
    private readonly entries;
    private prune;
    save(digest: string, meta: DeviceChallenge): void;
    consume(digest: string, nowSec: number): DeviceChallenge | null;
}
export declare function computeDeviceChallengeDigest(vaultId: string, accountId: string, deviceId: string, challenge: string, expiresAt: number): string;
export declare function canonicalDeviceProofMessage(vaultId: string, accountId: string, deviceId: string, challenge: string, expiresAt: number): Uint8Array;
export declare class SessionEngine {
    private readonly challengeStore;
    constructor(challengeStore?: ChallengeStore);
    /**
     * Issues a short-lived, single-use CSPRNG challenge bound to `(vaultId, accountId, deviceId, expiresAt)`.
     */
    issueDeviceChallenge(vaultId: string, accountId: string, deviceId: string, ttlSeconds?: number, nowSec?: number, options?: {
        persistInStore?: boolean;
    }): DeviceChallenge;
    /**
     * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device
     * AND consumes the issued single-use challenge atomically (blocking replays both in-memory and across restarts
     * via `state.usedDeviceChallenges`).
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
