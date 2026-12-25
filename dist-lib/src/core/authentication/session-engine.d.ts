/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Session Engine:
 * Issues and verifies hybrid-signed (`Ed25519 + ML-DSA-87`) session tokens carrying
 * authoritative `mfa` (true ONLY when TOTP was actually verified) and proof-verified `deviceId`.
 */
import { AccountPrivatePayload, AccountRecord, SessionClaims, VaultState } from '../types.ts';
export declare const DEFAULT_TOKEN_TTL_SECONDS = 3600;
export interface DeviceProof {
    deviceId: string;
    /** Unix epoch seconds used in the signed device challenge */
    timestamp: number;
    /** Base64URL Ed25519 signature over `hisn-device-auth:${vaultId}:${accountId}:${deviceId}:${timestamp}` */
    signature: string;
}
export declare class SessionEngine {
    /**
     * Verifies that a caller genuinely holds the Ed25519 private key of a previously enrolled trusted device.
     * Never trusts an unsigned deviceId string from the client!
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
