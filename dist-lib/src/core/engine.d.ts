/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { AccountRole, AccountSummary, AuditEntry, AuditVerificationResult, BackupBundle, CipherSuiteId, KdfProfileId, LoginResult, Permission, RegisterResult, SealedMessageBundle, SignedAuditCheckpoint, StorageAdapter, VaultIntegrityResult, VaultState, VerifiedSession } from './types.ts';
export interface HisnCoreOptions {
    storage: StorageAdapter;
    defaultKdfProfile?: KdfProfileId;
    defaultCipherSuite?: CipherSuiteId;
    minPasswordLength?: number;
    /**
     * Optional SHA-512 fingerprint of the root owner's Ed25519 + ML-DSA-87 public keys.
     * Pinning this value in your host app detects full vault replacement or root-key tampering.
     */
    expectedRootFingerprint?: string;
}
export interface AuthorityCredentials {
    username: string;
    password: string;
    totpCode?: string;
}
export interface RegisterInput {
    username: string;
    password: string;
    displayName?: string;
    /**
     * Ignored/forced to 'owner' for the very first account.
     * For subsequent accounts, defaults to 'member'; assigning any other role
     * strictly requires verified `authority` credentials of the root owner.
     */
    role?: AccountRole;
    authority?: AuthorityCredentials;
    kdfProfile?: KdfProfileId;
    cipherSuite?: CipherSuiteId;
    allowWeakPassword?: boolean;
    ttlSeconds?: number;
}
export interface LoginInput {
    username: string;
    password: string;
    totpCode?: string;
    ttlSeconds?: number;
}
export declare class HisnCore {
    private readonly storage;
    private readonly defaultKdfProfile;
    private readonly defaultCipherSuite;
    private readonly minPasswordLength;
    private readonly expectedRootFingerprint;
    constructor(options: HisnCoreOptions);
    isInitialized(): Promise<boolean>;
    private createInitialState;
    init(options?: {
        kdfProfile?: KdfProfileId;
        cipherSuite?: CipherSuiteId;
    }): Promise<VaultState>;
    private ensureStateUnlocked;
    private getAccountByUsername;
    private getAccountById;
    private getKnownSigningKeys;
    private verifyRootPin;
    private signManifest;
    private verifyManifestInternal;
    private assertManifestValid;
    private appendAudit;
    private buildPasswordWrap;
    private buildRecoveryWrap;
    private encryptPayload;
    private decryptAndVerifyPayload;
    private unwrapDekWithPassword;
    private recordFailureAndMaybeLock;
    private disposeUnlocked;
    /**
     * SINGLE unified authentication gate enforced across ALL sensitive operations.
     * Enforces:
     * - Anti-enumeration dummy Argon2id + identical error message
     * - Progressive exponential lockout (applies to BOTH password AND TOTP failures!)
     * - Mandatory TOTP verification when enabled (with replay protection)
     * - Encrypted identity cross-check + root manifest verification for privileged roles
     */
    private authenticateAndUnlock;
    private issueToken;
    register(input: RegisterInput): Promise<RegisterResult>;
    login(input: LoginInput): Promise<LoginResult>;
    verifyToken(token: string, requiredPermission?: Permission): Promise<VerifiedSession>;
    revokeToken(token: string): Promise<void>;
    listAccounts(): Promise<AccountSummary[]>;
    getVaultSummary(): Promise<{
        vaultId: string;
        schema: "hisn-vault/v2";
        createdAt: string;
        updatedAt: string;
        defaultKdfProfile: KdfProfileId;
        defaultCipherSuite: CipherSuiteId;
        rootFingerprint: string | null;
        accountCount: number;
        auditCount: number;
        revokedTokenCount: number;
    }>;
    getStateSnapshot(): Promise<VaultState>;
    getAuditLog(): Promise<AuditEntry[]>;
    getAuditCheckpoint(): Promise<SignedAuditCheckpoint | null>;
    verifyVaultIntegrity(externalCheckpoint?: SignedAuditCheckpoint): Promise<VaultIntegrityResult>;
    setSecret(username: string, password: string, key: string, value: string, totpCode?: string): Promise<void>;
    deleteSecret(username: string, password: string, key: string, totpCode?: string): Promise<void>;
    getSecrets(username: string, password: string, totpCode?: string): Promise<Record<string, string>>;
    sealForAccount(recipientUsername: string, plaintextMessage: string): Promise<SealedMessageBundle>;
    unsealMessage(username: string, password: string, bundle: SealedMessageBundle, totpCode?: string): Promise<string>;
    enableTotp(username: string, password: string, currentTotpCode?: string): Promise<{
        secret: string;
        otpAuthUri: string;
    }>;
    disableTotp(username: string, password: string, totpCode: string): Promise<void>;
    changePassword(username: string, oldPassword: string, newPassword: string, totpCode?: string, allowWeak?: boolean): Promise<void>;
    recoverAccount(username: string, recoveryKeyFormatted: string, newPassword: string, allowWeak?: boolean): Promise<{
        newRecoveryKey: string;
    }>;
    /**
     * Role management requires verified root-owner credentials so the updated
     * privileged-role manifest is cryptographically re-signed (Ed25519 + ML-DSA-87).
     */
    setRole(ownerAuth: AuthorityCredentials, targetUsername: string, newRole: AccountRole): Promise<AccountSummary>;
    deleteAccount(username: string, password: string, totpCode?: string): Promise<void>;
    exportBackup(passphrase: string, profile?: KdfProfileId): Promise<BackupBundle>;
    /**
     * CRITICAL FIX #4:
     * - Restoring into an empty/uninitialized vault is permitted with the backup passphrase.
     * - Overwriting an existing populated vault strictly requires verified `ownerAuth` credentials!
     */
    importBackup(bundle: BackupBundle, passphrase: string, ownerAuth?: AuthorityCredentials): Promise<VaultState>;
    /**
     * CRITICAL FIX #6:
     * - Verifies every SHA-512 link from GENESIS
     * - Rejects missing signatures on any entry where `expectSig === true` (prevents stripping!)
     * - Verifies BOTH Ed25519 + ML-DSA-87 signatures against active or archived keys
     * - Verifies internal & optional external `SignedAuditCheckpoint` (prevents tail truncation & history rewrite!)
     */
    verifyAuditLog(externalCheckpoint?: SignedAuditCheckpoint): Promise<AuditVerificationResult>;
    wipeVault(): Promise<void>;
}
