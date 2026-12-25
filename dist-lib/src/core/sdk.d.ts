/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Modular SDK Facade (`Hisn.create()`).
 * Exposes independent domain engines over the verified `HisnCore` engine
 * without breaking backwards compatibility or forcing any UI framework dependency.
 */
import { HisnCore, AuthorityCredentials, LoginInput, RegisterInput } from './engine.ts';
import { AbacPolicy, AccessDecision } from './policy.ts';
import { AccountRole, BackupBundle, CipherSuiteId, KdfProfileId, Permission, SealedMessageBundle, SignedAuditCheckpoint, StorageAdapter } from './types.ts';
export interface HisnCreateOptions {
    storage: StorageAdapter;
    security?: {
        kdf?: KdfProfileId;
        cipherSuite?: CipherSuiteId;
        minPasswordLength?: number;
        expectedRootFingerprint?: string;
        minManifestVersion?: number;
    };
    policies?: AbacPolicy[];
}
export interface HisnPlatform {
    readonly core: HisnCore;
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
        verify: (token: string, requiredPermission?: Permission) => ReturnType<HisnCore['verifyToken']>;
        revoke: (token: string) => ReturnType<HisnCore['revokeToken']>;
        changePassword: (username: string, oldPassword: string, newPassword: string, totpCode?: string, allowWeak?: boolean) => ReturnType<HisnCore['changePassword']>;
    };
    /** Authorization Engine (RBAC + ABAC, strict Default Deny) */
    readonly permissions: {
        check: (input: {
            session: string;
            permission: string;
            resource?: string;
            action?: string;
            deviceId?: string;
            mfaAuthenticated?: boolean;
        }) => Promise<AccessDecision>;
        setRole: (ownerAuth: AuthorityCredentials, targetUsername: string, role: AccountRole) => ReturnType<HisnCore['setRole']>;
        addPolicy: (policy: AbacPolicy) => void;
        removePolicy: (policyId: string) => boolean;
        listPolicies: () => AbacPolicy[];
    };
    /** Multi-Factor Authentication (TOTP RFC 6238) */
    readonly totp: {
        enable: (username: string, password: string, existingTotp?: string) => ReturnType<HisnCore['enableTotp']>;
        disable: (username: string, password: string, totpCode: string) => ReturnType<HisnCore['disableTotp']>;
    };
    /** Isolated Encrypted Vault Engine */
    readonly vault: {
        getSecrets: (username: string, password: string, totpCode?: string) => ReturnType<HisnCore['getSecrets']>;
        setSecret: (username: string, password: string, key: string, value: string, totpCode?: string) => ReturnType<HisnCore['setSecret']>;
        deleteSecret: (username: string, password: string, key: string, totpCode?: string) => ReturnType<HisnCore['deleteSecret']>;
        sealFor: (recipientUsername: string, message: string) => ReturnType<HisnCore['sealForAccount']>;
        unseal: (username: string, password: string, bundle: SealedMessageBundle, totpCode?: string) => ReturnType<HisnCore['unsealMessage']>;
    };
    /** Recovery Engine */
    readonly recovery: {
        recover: (username: string, recoveryKey: string, newPassword: string, allowWeak?: boolean) => ReturnType<HisnCore['recoverAccount']>;
    };
    /** Backup Engine */
    readonly backup: {
        export: (passphrase: string, profile?: KdfProfileId) => ReturnType<HisnCore['exportBackup']>;
        import: (bundle: BackupBundle, passphrase: string, ownerAuth?: AuthorityCredentials) => ReturnType<HisnCore['importBackup']>;
    };
    /** Audit Engine */
    readonly audit: {
        list: () => ReturnType<HisnCore['getAuditLog']>;
        checkpoint: () => ReturnType<HisnCore['getAuditCheckpoint']>;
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
