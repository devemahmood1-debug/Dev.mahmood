/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { AccountRole, AccountSummary, AuditEntry, AuditVerificationResult, BackupBundle, CipherSuiteId, KdfProfileId, LoginResult, Permission, RegisterResult, SealedMessageBundle, SignedAuditCheckpoint, StorageAdapter, VaultIntegrityResult, VaultState, VerifiedSession } from './types.ts';
import { AuditExportReport } from './audit.ts';
import { SecurityHealthReport } from './health.ts';
import { AbacPolicy, AccessDecision, PolicyEngine } from './policy.ts';
export interface HisnCoreOptions {
    storage: StorageAdapter;
    defaultKdfProfile?: KdfProfileId;
    defaultCipherSuite?: CipherSuiteId;
    minPasswordLength?: number;
    /**
     * Optional SHA-512 fingerprint of the root owner's Ed25519 + ML-DSA-87 public keys.
     * Pinning this outside the vault detects full vault replacement or root-key tampering.
     */
    expectedRootFingerprint?: string;
    /**
     * Optional minimum monotonic manifest version persisted outside the vault.
     * Defeats manifest/role rollback attacks (e.g. a demoted admin restoring an old vault.json).
     */
    minManifestVersion?: number;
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
     * Forced to 'owner' for the very first account.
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
    private readonly minManifestVersion;
    readonly policy: PolicyEngine;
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
    private verifyRootPin;
    private createSelfCertificate;
    private verifySelfCertificate;
    private signManifest;
    private verifyManifestInternal;
    private assertManifestValid;
    private assertAccountIdentityValid;
    private appendAudit;
    private buildPasswordWrap;
    private buildRecoveryWrap;
    private encryptPayload;
    private decryptAndVerifyPayload;
    private unwrapDekWithPassword;
    private recordFailureAndMaybeLock;
    private disposeUnlocked;
    /**
     * Unified authentication gate across ALL sensitive operations.
     * CRITICAL FIX #2: TOTP enforcement depends SOLELY on encrypted `payload.totpSecret`
     * and encrypted `payload.totpLastStepUsed` — NEVER on unprotected `record.totp.enabled`!
     */
    private authenticateAndUnlock;
    private issueToken;
    register(input: RegisterInput): Promise<RegisterResult>;
    /**
     * Lets the root owner cryptographically endorse an unendorsed member's public keys & role
     * into the monotonic root-signed manifest.
     */
    endorseAccount(ownerAuth: AuthorityCredentials, targetUsername: string): Promise<{
        manifestVersion: number;
    }>;
    login(input: LoginInput): Promise<LoginResult>;
    verifyToken(token: string, requiredPermission?: Permission): Promise<VerifiedSession>;
    /**
     * Evaluates RBAC + ABAC authorization policy (strict Default Deny) against a verified session token.
     */
    checkPermission(token: string, permission: string, context?: {
        resource?: string;
        action?: string;
        deviceId?: string;
        mfaAuthenticated?: boolean;
    }): Promise<AccessDecision>;
    addPolicy(policy: AbacPolicy): void;
    removePolicy(policyId: string): boolean;
    /**
     * P0 FIX: Verifies token format, strict claims schema, account identity, and BOTH hybrid signatures
     * BEFORE adding `jti` to `revokedTokenIds`. Also prunes expired entries and caps list size.
     */
    revokeToken(token: string): Promise<void>;
    listAccounts(): Promise<AccountSummary[]>;
    getVaultSummary(): Promise<{
        vaultId: string;
        schema: "hisn-vault/v3";
        createdAt: string;
        updatedAt: string;
        defaultKdfProfile: KdfProfileId;
        defaultCipherSuite: CipherSuiteId;
        rootFingerprint: string | null;
        manifestVersion: number | null;
        accountCount: number;
        auditCount: number;
        revokedTokenCount: number;
    }>;
    /**
     * Secret-free diagnostics summary (replaces unsafe direct state inspection in UI/host apps).
     */
    getDiagnostics(): Promise<{
        vaultId: string;
        schema: "hisn-vault/v3";
        createdAt: string;
        updatedAt: string;
        defaultKdfProfile: KdfProfileId;
        defaultCipherSuite: CipherSuiteId;
        rootFingerprint: string | null;
        manifestVersion: number | null;
        accountCount: number;
        auditCount: number;
        revokedTokenCount: number;
        integrity: VaultIntegrityResult;
        policyCount: number;
    }>;
    /**
     * Produces a secret-free Security Health Report suitable for UI dashboards or export.
     */
    getSecurityHealthReport(externalCheckpoint?: SignedAuditCheckpoint): Promise<SecurityHealthReport>;
    /**
     * Runs a non-destructive tamper-detection simulation on an isolated in-memory copy of the audit log.
     */
    simulateAuditTamper(): Promise<AuditVerificationResult>;
    exportAuditReport(externalCheckpoint?: SignedAuditCheckpoint): Promise<AuditExportReport | null>;
    /**
     * @deprecated Prefer `getDiagnostics()`, `getSecurityHealthReport()`, or `simulateAuditTamper()`
     * so sensitive key-wrap metadata is never exposed to UI components.
     */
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
    setRole(ownerAuth: AuthorityCredentials, targetUsername: string, newRole: AccountRole): Promise<{
        account: AccountSummary;
        manifestVersion: number;
    }>;
    deleteAccount(username: string, password: string, totpCode?: string, ownerAuth?: AuthorityCredentials): Promise<{
        manifestVersion: number | null;
    }>;
    exportBackup(passphrase: string, profile?: KdfProfileId): Promise<BackupBundle>;
    importBackup(bundle: BackupBundle, passphrase: string, ownerAuth?: AuthorityCredentials): Promise<VaultState>;
    /**
     * CRITICAL FIX #1:
     * - Missing `auditCheckpoint` in a populated vault MUST FAIL!
     * - Any entry whose type is in `ALWAYS_SIGNED_AUDIT_TYPES` MUST have `expectSig === true`
     *   AND valid Ed25519 + ML-DSA-87 signatures (prevents setting expectSig:false + recomputing chain!).
     * - Verifies both internal and optional external `SignedAuditCheckpoint`.
     */
    verifyAuditLog(externalCheckpoint?: SignedAuditCheckpoint): Promise<AuditVerificationResult>;
    /**
     * CRITICAL FIX #5:
     * Clearing a populated vault strictly requires verified root-owner credentials
     * so callers cannot bypass importBackup authorization by calling wipeVault() first!
     */
    wipeVault(ownerAuth?: AuthorityCredentials): Promise<void>;
}
