/**
 * @license
 * SPDX-License-Identifier: MIT
 */
import { AccountRole, AccountSummary, AuditEntry, AuditVerificationResult, BackupBundle, BackupImportOptions, CipherSuiteId, DeviceChallenge, KdfProfileId, LoginResult, OwnerApprovalToken, Permission, PolicyConfigSnapshot, RegisterResult, SealedMessageBundle, SignedAuditCheckpoint, StorageAdapter, UnsealResult, VaultIntegrityResult, VaultState, VerifiedSession } from './types.ts';
import { AuditExportReport } from './audit/audit-engine.ts';
import { ChallengeStore, DeviceProof } from './authentication/session-engine.ts';
import { AbacPolicy, AccessDecision } from './authorization/policy-engine.ts';
import { SecurityHealthReport } from './health.ts';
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
    /** Optional pluggable challenge store for single-use device proof nonces */
    challengeStore?: ChallengeStore;
    /**
     * When true, fails closed on populated vaults that do not contain a persisted,
     * integrity-verified `policyConfig` snapshot.
     */
    requirePolicyConfig?: boolean;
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
    /** Optional Ed25519 proof-of-possession of a previously enrolled trusted device key */
    deviceProof?: DeviceProof;
}
export interface AuthorizationContext {
    resource?: string;
    action?: string;
    ownerApproval?: OwnerApprovalToken;
}
/**
 * Safe options accepted by vault data operations (`getSecret`, `getSecrets`, `setSecret`, `deleteSecret`, `unsealMessage`).
 * Intentionally omits `resource` and `action` so callers can NEVER spoof authorization targets (confused-deputy defense).
 */
export interface VaultOperationOptions {
    ownerApproval?: OwnerApprovalToken;
    deviceProof?: DeviceProof;
}
export declare class HisnCore {
    private readonly storage;
    private readonly defaultKdfProfile;
    private readonly defaultCipherSuite;
    private readonly minPasswordLength;
    private readonly expectedRootFingerprint;
    private readonly minManifestVersion;
    private readonly requirePolicyConfig;
    private loadedPolicyFingerprint;
    private loadedPolicyVaultId;
    private activePolicyVaultId;
    private readonly observedPolicyVaultIds;
    private readonly observedBootstrapPolicyHashes;
    private readonly policy;
    private readonly permissionEngine;
    private readonly sessionEngine;
    private readonly totpEngine;
    private readonly keyManager;
    private readonly vaultEngine;
    private readonly integrityEngine;
    constructor(options: HisnCoreOptions);
    isInitialized(): Promise<boolean>;
    private createInitialState;
    init(options?: {
        kdfProfile?: KdfProfileId;
        cipherSuite?: CipherSuiteId;
        policies?: readonly AbacPolicy[];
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
    private verifyPolicyConfigInternal;
    private resetPolicyState;
    private observePolicyVault;
    private syncPersistedPoliciesIfPresent;
    private assertPolicyConfigValid;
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
    /**
     * Unified Authorization Gate enforced inside the core for ALL vault data operations.
     * Uses ONLY verified `mfaVerified` and proof-verified `verifiedDeviceId` — never caller claims.
     * Enforces `PENDING_OWNER_APPROVAL` by requiring a valid, single-use, owner-signed approval token.
     */
    private authorizeUnlockedOrThrow;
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
    /**
     * Issues a single-use CSPRNG challenge internally bound to `(vaultId, challengeId, accountId, deviceId, expiresAt)`
     * without exposing `accountId` in the returned public `DeviceChallenge`.
     * Returns a synthetic unstored challenge with a fresh random `challengeId` for unknown usernames
     * to prevent username enumeration.
     */
    issueDeviceChallenge(username: string, deviceId: string, ttlSeconds?: number): Promise<DeviceChallenge>;
    /**
     * Enrolls a trusted device Ed25519 public key inside the account's encrypted payload.
     * Subsequent logins may present an Ed25519 `deviceProof` to bind `claims.deviceId` cryptographically.
     */
    registerDevice(username: string, password: string, deviceId: string, deviceEd25519PublicBase64Url: string, totpCode?: string): Promise<{
        deviceId: string;
    }>;
    revokeDevice(username: string, password: string, deviceId: string, totpCode?: string): Promise<void>;
    /**
     * Issues a hybrid-signed, single-use OwnerApprovalToken strictly bound to a requester, permission,
     * resource, action, and short expiry window (max 15 min).
     */
    issueOwnerApproval(ownerAuth: AuthorityCredentials, request: {
        requesterUsername: string;
        permission: string;
        resource?: string;
        action?: string;
        ttlSeconds?: number;
    }): Promise<OwnerApprovalToken>;
    verifyToken(token: string, requiredPermission?: Permission | string, context?: AuthorizationContext): Promise<VerifiedSession>;
    /**
     * Verifies a session while the caller owns the storage transaction lock.
     * Keeping state read, policy synchronization, authorization, and approval consumption
     * inside one transaction prevents a concurrent vault replacement from validating a
     * token against one vault and returning a decision/data snapshot from another.
     */
    private verifyTokenUnlocked;
    /**
     * P0 FIX: Extracts `mfaAuthenticated` and `deviceId` EXCLUSIVELY from verified, hybrid-signed
     * `SessionClaims`. Callers can no longer spoof MFA or device identity via arguments!
     */
    checkPermission(token: string, permission: string, context?: {
        resource?: string;
        action?: string;
    }): Promise<AccessDecision>;
    /**
     * Returns active ABAC policies only to a caller with a verified session and `audit:read`.
     * Policy definitions can contain account identifiers, device identifiers, and resource metadata.
     */
    listPolicies(sessionToken: string): Promise<AbacPolicy[]>;
    /**
     * Authenticated read of active ABAC policies (enforces `audit:read` on populated vaults).
     */
    listPoliciesAuthorized(sessionToken: string): Promise<AbacPolicy[]>;
    /**
     * Persists the active (or provided) ABAC policy set inside the vault state with a
     * monotonic version, canonical SHA-512 hash, and MANDATORY hybrid root-owner signature.
     * Also serves as the authenticated bootstrap/repair path when `requirePolicyConfig: true`.
     * Logs a signed `POLICY_CONFIG_UPDATED` audit entry and updates the audit checkpoint.
     */
    persistPolicies(ownerAuth: AuthorityCredentials, policies?: readonly AbacPolicy[]): Promise<PolicyConfigSnapshot>;
    /**
     * P0/P1 FIX:
     * - Verifies token format, strict claims schema, account identity, and BOTH hybrid signatures BEFORE revoking.
     * - Requires verified `signerAuth` (token owner or root owner) so `TOKEN_REVOKED` is ALWAYS hybrid-signed
     *   and `auditCheckpoint` is immediately updated!
     * - Fails closed via `pruneRevokedTokens(..., { reserveSlot: true })` so unexpired revocations are NEVER evicted.
     */
    revokeToken(token: string, signerAuth: AuthorityCredentials): Promise<void>;
    private assertAuthorizedRead;
    /**
     * Lists vault accounts (public metadata summaries, never secrets).
     * On populated vaults, strictly requires a verified session with `accounts:read` (`owner`/`admin`).
     */
    listAccounts(sessionToken?: string): Promise<AccountSummary[]>;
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
     * @deprecated Demo/test-only helper removed from the production `HisnPlatform` SDK surface.
     * Runs a non-destructive tamper-detection simulation on an isolated in-memory copy of the audit log.
     */
    simulateAuditTamper(): Promise<AuditVerificationResult>;
    /**
     * Exports a redacted audit report.
     * On populated vaults, strictly requires a verified session with `audit:read` (`owner`/`admin`).
     */
    exportAuditReport(externalCheckpoint?: SignedAuditCheckpoint, sessionToken?: string): Promise<AuditExportReport | null>;
    /**
     * @deprecated Prefer `getDiagnostics()` or `getSecurityHealthReport()`.
     * On populated vaults, strictly requires verified root-owner credentials to prevent leaking
     * account key-wrap metadata to unauthenticated callers.
     */
    getStateSnapshot(ownerAuth?: AuthorityCredentials): Promise<VaultState>;
    /**
     * Returns vault audit entries.
     * On populated vaults, strictly requires a verified session with `audit:read` (`owner`/`admin`).
     */
    getAuditLog(sessionToken?: string): Promise<AuditEntry[]>;
    getAuditCheckpoint(): Promise<SignedAuditCheckpoint | null>;
    /**
     * Explicitly signs a new `AUDIT_CHECKPOINT_CREATED` entry and updates `auditCheckpoint`
     * so any unanchored tail entries (e.g. failed logins, exports, unsigned seals) are anchored.
     */
    createAuditCheckpoint(signerAuth: AuthorityCredentials): Promise<SignedAuditCheckpoint>;
    verifyVaultIntegrity(externalCheckpoint?: SignedAuditCheckpoint): Promise<VaultIntegrityResult>;
    setSecret(username: string, password: string, key: string, value: string, totpCode?: string, options?: VaultOperationOptions): Promise<void>;
    deleteSecret(username: string, password: string, key: string, totpCode?: string, options?: VaultOperationOptions): Promise<void>;
    /**
     * Reads a single secret isolated by its real resource identifier (`secret:${key}`).
     * Never returns unrelated secrets and never trusts caller-supplied resource/action overrides.
     */
    getSecret(username: string, password: string, key: string, totpCode?: string, options?: VaultOperationOptions): Promise<string | null>;
    getSecrets(username: string, password: string, totpCode?: string, options?: VaultOperationOptions): Promise<Record<string, string>>;
    sealForAccount(recipientUsername: string, plaintextMessage: string, options?: {
        version?: 1 | 2;
        senderAuth?: AuthorityCredentials;
    }): Promise<SealedMessageBundle>;
    unsealMessageWithMetadata(username: string, password: string, bundle: SealedMessageBundle, totpCode?: string, options?: VaultOperationOptions): Promise<UnsealResult>;
    unsealMessage(username: string, password: string, bundle: SealedMessageBundle, totpCode?: string, options?: VaultOperationOptions): Promise<string>;
    /**
     * Two-step TOTP enrollment (Step 1): generates and stores a pending encrypted secret
     * without enabling MFA yet, preventing lockouts if the user never saves it to an authenticator app.
     */
    beginTotpEnrollment(username: string, password: string, currentTotpCode?: string): Promise<{
        secret: string;
        otpAuthUri: string;
    }>;
    /**
     * Two-step TOTP enrollment (Step 2): verifies a live 6-digit code against the encrypted
     * pending secret before activating TOTP and invalidating prior password-only sessions.
     */
    confirmTotpEnrollment(username: string, password: string, confirmationCode: string, currentTotpCode?: string): Promise<{
        totpEnabled: true;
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
    exportBackup(passphrase: string, profile?: KdfProfileId, ownerAuth?: AuthorityCredentials, options?: {
        allowWeakPassphrase?: boolean;
    }): Promise<BackupBundle>;
    importBackup(bundle: BackupBundle, passphrase: string, ownerAuth?: AuthorityCredentials, optionsOrExternalCheckpoint?: SignedAuditCheckpoint | BackupImportOptions): Promise<VaultState>;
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
