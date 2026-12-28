/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Modular SDK Facade (`Hisn.create()`).
 * Exposes independent domain engines over the verified `HisnCore` engine
 * without breaking backwards compatibility or forcing any UI framework dependency.
 */
import { HisnCore, AuthorityCredentials, AuthorizationContext, LoginInput, RegisterInput, VaultOperationOptions } from './engine.ts';
import { ChallengeStore } from './authentication/session-engine.ts';
import { AbacPolicy, AccessDecision } from './policy.ts';
import { AccountRole, BackupBundle, BackupImportOptions, CipherSuiteId, KdfProfileId, OwnerApprovalToken, Permission, PolicyConfigSnapshot, SealedMessageBundle, SignedAuditCheckpoint, StorageAdapter } from './types.ts';
export interface HisnCreateOptions {
    storage: StorageAdapter;
    security?: {
        kdf?: KdfProfileId;
        cipherSuite?: CipherSuiteId;
        minPasswordLength?: number;
        expectedRootFingerprint?: string;
        minManifestVersion?: number;
        requirePolicyConfig?: boolean;
    };
    challengeStore?: ChallengeStore;
    policies?: AbacPolicy[];
}
export type { VaultOperationOptions };
export interface HisnPlatform {
    /** Identity Engine */
    readonly accounts: {
        register: (input: RegisterInput) => ReturnType<HisnCore['register']>;
        list: () => ReturnType<HisnCore['listAccounts']>;
        endorse: (ownerAuth: AuthorityCredentials, username: string) => ReturnType<HisnCore['endorseAccount']>;
        delete: (username: string, password: string, totpCode?: string, ownerAuth?: AuthorityCredentials) => ReturnType<HisnCore['deleteAccount']>;
    };
    /** Authentication & Session Engine */
    readonly sessions: {
        login: (input: LoginInput) => ReturnType<HisnCore['login']>;
        verify: (token: string, requiredPermission?: Permission | string, context?: AuthorizationContext) => ReturnType<HisnCore['verifyToken']>;
        revoke: (token: string, signerAuth: AuthorityCredentials) => ReturnType<HisnCore['revokeToken']>;
        changePassword: (username: string, oldPassword: string, newPassword: string, totpCode?: string, allowWeak?: boolean) => ReturnType<HisnCore['changePassword']>;
    };
    /** Trusted Device Engine (Ed25519 proof-of-possession) */
    readonly devices: {
        challenge: (username: string, deviceId: string, ttlSeconds?: number) => ReturnType<HisnCore['issueDeviceChallenge']>;
        register: (username: string, password: string, deviceId: string, deviceEd25519PublicBase64Url: string, totpCode?: string) => ReturnType<HisnCore['registerDevice']>;
        revoke: (username: string, password: string, deviceId: string, totpCode?: string) => ReturnType<HisnCore['revokeDevice']>;
    };
    /** Single-Use Hybrid-Signed Owner Approvals */
    readonly approvals: {
        issue: (ownerAuth: AuthorityCredentials, request: {
            requesterUsername: string;
            permission: string;
            resource?: string;
            action?: string;
            ttlSeconds?: number;
        }) => Promise<OwnerApprovalToken>;
    };
    /** Authorization Engine (RBAC + ABAC, strict Default Deny; MFA/device strictly from signed session claims) */
    readonly permissions: {
        check: (input: {
            session: string;
            permission: string;
            resource?: string;
            action?: string;
        }) => Promise<AccessDecision>;
        setRole: (ownerAuth: AuthorityCredentials, targetUsername: string, role: AccountRole) => ReturnType<HisnCore['setRole']>;
        listPolicies: () => AbacPolicy[];
        persistPolicies: (ownerAuth: AuthorityCredentials, policies?: readonly AbacPolicy[]) => Promise<PolicyConfigSnapshot>;
    };
    /** Multi-Factor Authentication (TOTP RFC 6238) */
    readonly totp: {
        beginEnrollment: (username: string, password: string, existingTotp?: string) => ReturnType<HisnCore['beginTotpEnrollment']>;
        confirmEnrollment: (username: string, password: string, confirmationCode: string, existingTotp?: string) => ReturnType<HisnCore['confirmTotpEnrollment']>;
        enable: (username: string, password: string, existingTotp?: string) => ReturnType<HisnCore['enableTotp']>;
        disable: (username: string, password: string, totpCode: string) => ReturnType<HisnCore['disableTotp']>;
    };
    /** Isolated Encrypted Vault Engine (core-enforced RBAC/ABAC/MFA/device/approval) */
    readonly vault: {
        getSecret: (username: string, password: string, key: string, totpCode?: string, options?: VaultOperationOptions) => ReturnType<HisnCore['getSecret']>;
        getSecrets: (username: string, password: string, totpCode?: string, options?: VaultOperationOptions) => ReturnType<HisnCore['getSecrets']>;
        setSecret: (username: string, password: string, key: string, value: string, totpCode?: string, options?: VaultOperationOptions) => ReturnType<HisnCore['setSecret']>;
        deleteSecret: (username: string, password: string, key: string, totpCode?: string, options?: VaultOperationOptions) => ReturnType<HisnCore['deleteSecret']>;
        sealFor: (recipientUsername: string, message: string, options?: {
            version?: 1 | 2;
            senderAuth?: AuthorityCredentials;
        }) => ReturnType<HisnCore['sealForAccount']>;
        unseal: (username: string, password: string, bundle: SealedMessageBundle, totpCode?: string, options?: VaultOperationOptions) => ReturnType<HisnCore['unsealMessage']>;
        unsealWithMetadata: (username: string, password: string, bundle: SealedMessageBundle, totpCode?: string, options?: VaultOperationOptions) => ReturnType<HisnCore['unsealMessageWithMetadata']>;
    };
    /** Recovery Engine */
    readonly recovery: {
        recover: (username: string, recoveryKey: string, newPassword: string, allowWeak?: boolean) => ReturnType<HisnCore['recoverAccount']>;
    };
    /** Backup Engine */
    readonly backup: {
        export: (passphrase: string, profile?: KdfProfileId, ownerAuth?: AuthorityCredentials, options?: {
            allowWeakPassphrase?: boolean;
        }) => ReturnType<HisnCore['exportBackup']>;
        import: (bundle: BackupBundle, passphrase: string, ownerAuth?: AuthorityCredentials, optionsOrExternalCheckpoint?: SignedAuditCheckpoint | BackupImportOptions) => ReturnType<HisnCore['importBackup']>;
    };
    /** Audit Engine */
    readonly audit: {
        list: () => ReturnType<HisnCore['getAuditLog']>;
        checkpoint: () => ReturnType<HisnCore['getAuditCheckpoint']>;
        createCheckpoint: (signerAuth: AuthorityCredentials) => ReturnType<HisnCore['createAuditCheckpoint']>;
        verify: (externalCheckpoint?: SignedAuditCheckpoint) => ReturnType<HisnCore['verifyAuditLog']>;
        simulateTamper: () => ReturnType<HisnCore['simulateAuditTamper']>;
        exportReport: (externalCheckpoint?: SignedAuditCheckpoint) => ReturnType<HisnCore['exportAuditReport']>;
    };
    /** Integrity & Diagnostics Engine */
    readonly integrity: {
        verify: (externalCheckpoint?: SignedAuditCheckpoint) => ReturnType<HisnCore['verifyVaultIntegrity']>;
        healthReport: (externalCheckpoint?: SignedAuditCheckpoint) => ReturnType<HisnCore['getSecurityHealthReport']>;
        diagnostics: () => ReturnType<HisnCore['getDiagnostics']>;
        wipe: (ownerAuth?: AuthorityCredentials) => ReturnType<HisnCore['wipeVault']>;
    };
}
export declare const Hisn: {
    create(options: HisnCreateOptions): Promise<HisnPlatform>;
};
