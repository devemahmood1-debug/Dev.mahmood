/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { CipherEnvelope, CipherSuiteId, KdfParams, KdfProfileId, PasswordAssessment } from './types.ts';
export declare const KDF_PROFILES: Readonly<Record<KdfProfileId, Readonly<KdfParams>>>;
export declare const KDF_LIMITS: Readonly<{
    readonly minM: 16384;
    readonly maxM: 262144;
    readonly minT: 2;
    readonly maxT: 8;
    readonly minP: 1;
    readonly maxP: 4;
    readonly maxWorkUnits: 1048576;
    readonly minSaltBytes: 16;
    readonly maxSaltBytes: 64;
}>;
export declare function assertValidKdfParams(kdf: {
    alg?: unknown;
    m: unknown;
    t: unknown;
    p: unknown;
} | null | undefined): asserts kdf is {
    alg: 'argon2id';
    m: number;
    t: number;
    p: number;
};
export declare function utf8ToBytes(str: string): Uint8Array;
export declare function bytesToUtf8(bytes: Uint8Array): string;
export declare function randomBytes(length: number): Uint8Array;
export declare function zeroize(...buffers: Array<Uint8Array | null | undefined>): void;
/**
 * Best-effort fixed-iteration byte-array equality check.
 *
 * Security note (JS/JIT timing limitations):
 * JavaScript engines (V8, SpiderMonkey, JavaScriptCore) perform JIT optimization,
 * garbage collection, and speculative execution; managed runtimes cannot provide
 * hardware-enforced, formal constant-time guarantees. This helper avoids early
 * return on byte mismatch and accumulates differences over `max(a.length, b.length)`
 * to reduce trivial byte-by-byte timing leaks, and does not compare secrets directly
 * with `===`.
 */
export declare function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean;
export declare function bytesToBase64Url(bytes: Uint8Array): string;
export declare function base64UrlToBytes(input: string): Uint8Array;
/**
 * Strict canonical Base64URL decoder:
 * rejects whitespace, padding characters, invalid lengths (`len % 4 === 1`),
 * and non-canonical trailing bits where re-encoding differs from the input string.
 */
export declare function strictBase64UrlToBytes(input: string): Uint8Array;
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function sha512Base64Url(data: Uint8Array): string;
export declare function keyFingerprint(publicKeyBase64Url: string): string;
export declare function rootOwnerFingerprint(ed25519PublicB64: string, mlDsa87PublicB64: string): string;
export interface DerivedKeys {
    aesSivKey: Uint8Array;
    xchachaKey: Uint8Array;
    authVerifier: Uint8Array;
}
export declare function expandDomainKeys(masterKey: Uint8Array, salt: Uint8Array, context: string): DerivedKeys;
export declare function derivePasswordKeys(password: string, salt: Uint8Array, kdf: {
    alg?: unknown;
    m: number;
    t: number;
    p: number;
}, context: string): Promise<DerivedKeys>;
export declare function deriveDekSubkeys(dek: Uint8Array, purpose: string): {
    aesSivKey: Uint8Array;
    xchachaKey: Uint8Array;
};
/**
 * Dual-layer cascade AEAD encryption (AES-256-GCM-SIV inner + XChaCha20-Poly1305 outer)
 * or single-layer XChaCha20-Poly1305 with strict AAD context binding.
 */
export declare function encryptEnvelope(plaintext: Uint8Array, keys: {
    aesSivKey: Uint8Array;
    xchachaKey: Uint8Array;
}, aadText: string, suite: CipherSuiteId): CipherEnvelope;
export declare function decryptEnvelope(envelope: CipherEnvelope, keys: {
    aesSivKey: Uint8Array;
    xchachaKey: Uint8Array;
}, aadText: string): Uint8Array;
export declare function generateHybridIdentityKeys(): {
    ed25519Public: Uint8Array<ArrayBuffer>;
    ed25519Secret: Uint8Array<ArrayBuffer>;
    mlDsa87Public: Uint8Array<ArrayBuffer>;
    mlDsa87Secret: Uint8Array<ArrayBuffer>;
    x25519Public: Uint8Array<ArrayBuffer>;
    x25519Secret: Uint8Array<ArrayBuffer>;
    mlKem1024Public: Uint8Array<ArrayBuffer>;
    mlKem1024Secret: Uint8Array<ArrayBuffer>;
};
export declare function hybridSign(message: Uint8Array, ed25519Secret: Uint8Array, mlDsa87Secret: Uint8Array): {
    ed25519Sig: Uint8Array;
    mlDsa87Sig: Uint8Array;
};
export declare function hybridVerify(message: Uint8Array, ed25519Sig: Uint8Array, mlDsa87Sig: Uint8Array, ed25519Public: Uint8Array, mlDsa87Public: Uint8Array): {
    ed25519: boolean;
    mlDsa87: boolean;
};
/**
 * Hybrid Post-Quantum KEM (X25519 + ML-KEM-1024) combined through HKDF-SHA512.
 */
export declare function hybridKemEncapsulate(recipientX25519Public: Uint8Array, recipientMlKem1024Public: Uint8Array): {
    ephemeralX25519Public: Uint8Array;
    mlKem1024Ciphertext: Uint8Array;
    keys: {
        aesSivKey: Uint8Array;
        xchachaKey: Uint8Array;
    };
};
export declare function hybridKemDecapsulate(ephemeralX25519Public: Uint8Array, mlKem1024Ciphertext: Uint8Array, recipientX25519Secret: Uint8Array, recipientMlKem1024Secret: Uint8Array): {
    aesSivKey: Uint8Array;
    xchachaKey: Uint8Array;
};
/**
 * Canonical 4-byte big-endian length-prefixed concatenation used for unambiguous
 * transcript binding in `hisn-pq-sealed/v2`.
 */
export declare function lengthPrefixedConcat(parts: readonly Uint8Array[]): Uint8Array;
export interface HybridKemV2Context {
    recipientId: string;
    senderId?: string | null;
}
/**
 * Hybrid Post-Quantum KEM v2 (X25519 + ML-KEM-1024) with full canonical transcript binding.
 *
 * Binds `ephX || ctKEM || pkX || pkKEM || recipientId || senderId?` into the HKDF-SHA512 salt
 * using 4-byte big-endian length-prefixed encoding, following modern hybrid KEM combiner
 * transcript-binding patterns (e.g. X-Wing / IETF hybrid KEM drafts).
 *
 * Note: requires independent cryptographic review before production 1.0.0 adoption.
 */
export declare function hybridKemEncapsulateV2(recipientX25519Public: Uint8Array, recipientMlKem1024Public: Uint8Array, context: HybridKemV2Context): {
    ephemeralX25519Public: Uint8Array;
    mlKem1024Ciphertext: Uint8Array;
    keys: {
        aesSivKey: Uint8Array;
        xchachaKey: Uint8Array;
    };
};
export declare function hybridKemDecapsulateV2(ephemeralX25519Public: Uint8Array, mlKem1024Ciphertext: Uint8Array, recipientX25519Secret: Uint8Array, recipientMlKem1024Secret: Uint8Array, recipientX25519Public: Uint8Array, recipientMlKem1024Public: Uint8Array, context: HybridKemV2Context): {
    aesSivKey: Uint8Array;
    xchachaKey: Uint8Array;
};
/**
 * Generates a 256-bit recovery key with a 1-byte SHA-512 checksum formatted in 4-char uppercase hex groups.
 */
export declare function generateRecoveryKey(): {
    formatted: string;
    rawBytes: Uint8Array;
};
export declare function parseRecoveryKey(input: string): Uint8Array;
export declare function assessPassword(password: string, minLength?: number): PasswordAssessment;
export declare function bytesToBase32(bytes: Uint8Array): string;
export declare function base32ToBytes(input: string): Uint8Array;
export declare function generateTotpSecret(): string;
export declare function computeTotpCode(secretBase32: string, step: number): string;
export declare function verifyTotpCode(secretBase32: string, code: string, lastStepUsed: number, nowMs?: number): {
    valid: boolean;
    matchedStep: number;
};
export declare function buildOtpAuthUri(secretBase32: string, username: string, issuer?: string): string;
export declare function uuidV4(): string;
