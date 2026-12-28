/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Modular SDK Facade (`Hisn.create()`).
 * Exposes independent domain engines over the verified `HisnCore` engine
 * without breaking backwards compatibility or forcing any UI framework dependency.
 */

import {
  HisnCore,
  AuthorityCredentials,
  AuthorizationContext,
  LoginInput,
  RegisterInput,
  VaultOperationOptions,
} from './engine.ts';
import { ChallengeStore } from './authentication/session-engine.ts';
import { AbacPolicy, AccessDecision } from './policy.ts';
import {
  AccountRole,
  BackupBundle,
  BackupImportOptions,
  CipherSuiteId,
  KdfProfileId,
  OwnerApprovalToken,
  Permission,
  PolicyConfigSnapshot,
  SealedMessageBundle,
  SignedAuditCheckpoint,
  StorageAdapter,
} from './types.ts';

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
    delete: (
      username: string,
      password: string,
      totpCode?: string,
      ownerAuth?: AuthorityCredentials,
    ) => ReturnType<HisnCore['deleteAccount']>;
  };
  /** Authentication & Session Engine */
  readonly sessions: {
    login: (input: LoginInput) => ReturnType<HisnCore['login']>;
    verify: (
      token: string,
      requiredPermission?: Permission | string,
      context?: AuthorizationContext,
    ) => ReturnType<HisnCore['verifyToken']>;
    revoke: (token: string, signerAuth: AuthorityCredentials) => ReturnType<HisnCore['revokeToken']>;
    changePassword: (
      username: string,
      oldPassword: string,
      newPassword: string,
      totpCode?: string,
      allowWeak?: boolean,
    ) => ReturnType<HisnCore['changePassword']>;
  };
  /** Trusted Device Engine (Ed25519 proof-of-possession) */
  readonly devices: {
    challenge: (
      username: string,
      deviceId: string,
      ttlSeconds?: number,
    ) => ReturnType<HisnCore['issueDeviceChallenge']>;
    register: (
      username: string,
      password: string,
      deviceId: string,
      deviceEd25519PublicBase64Url: string,
      totpCode?: string,
    ) => ReturnType<HisnCore['registerDevice']>;
    revoke: (
      username: string,
      password: string,
      deviceId: string,
      totpCode?: string,
    ) => ReturnType<HisnCore['revokeDevice']>;
  };
  /** Single-Use Hybrid-Signed Owner Approvals */
  readonly approvals: {
    issue: (
      ownerAuth: AuthorityCredentials,
      request: {
        requesterUsername: string;
        permission: string;
        resource?: string;
        action?: string;
        ttlSeconds?: number;
      },
    ) => Promise<OwnerApprovalToken>;
  };
  /** Authorization Engine (RBAC + ABAC, strict Default Deny; MFA/device strictly from signed session claims) */
  readonly permissions: {
    check: (input: {
      session: string;
      permission: string;
      resource?: string;
      action?: string;
    }) => Promise<AccessDecision>;
    setRole: (
      ownerAuth: AuthorityCredentials,
      targetUsername: string,
      role: AccountRole,
    ) => ReturnType<HisnCore['setRole']>;
    listPolicies: () => AbacPolicy[];
    persistPolicies: (
      ownerAuth: AuthorityCredentials,
      policies?: readonly AbacPolicy[],
    ) => Promise<PolicyConfigSnapshot>;
  };
  /** Multi-Factor Authentication (TOTP RFC 6238) */
  readonly totp: {
    beginEnrollment: (
      username: string,
      password: string,
      existingTotp?: string,
    ) => ReturnType<HisnCore['beginTotpEnrollment']>;
    confirmEnrollment: (
      username: string,
      password: string,
      confirmationCode: string,
      existingTotp?: string,
    ) => ReturnType<HisnCore['confirmTotpEnrollment']>;
    enable: (username: string, password: string, existingTotp?: string) => ReturnType<HisnCore['enableTotp']>;
    disable: (username: string, password: string, totpCode: string) => ReturnType<HisnCore['disableTotp']>;
  };
  /** Isolated Encrypted Vault Engine (core-enforced RBAC/ABAC/MFA/device/approval) */
  readonly vault: {
    getSecret: (
      username: string,
      password: string,
      key: string,
      totpCode?: string,
      options?: VaultOperationOptions,
    ) => ReturnType<HisnCore['getSecret']>;
    getSecrets: (
      username: string,
      password: string,
      totpCode?: string,
      options?: VaultOperationOptions,
    ) => ReturnType<HisnCore['getSecrets']>;
    setSecret: (
      username: string,
      password: string,
      key: string,
      value: string,
      totpCode?: string,
      options?: VaultOperationOptions,
    ) => ReturnType<HisnCore['setSecret']>;
    deleteSecret: (
      username: string,
      password: string,
      key: string,
      totpCode?: string,
      options?: VaultOperationOptions,
    ) => ReturnType<HisnCore['deleteSecret']>;
    sealFor: (
      recipientUsername: string,
      message: string,
      options?: { version?: 1 | 2; senderAuth?: AuthorityCredentials },
    ) => ReturnType<HisnCore['sealForAccount']>;
    unseal: (
      username: string,
      password: string,
      bundle: SealedMessageBundle,
      totpCode?: string,
      options?: VaultOperationOptions,
    ) => ReturnType<HisnCore['unsealMessage']>;
    unsealWithMetadata: (
      username: string,
      password: string,
      bundle: SealedMessageBundle,
      totpCode?: string,
      options?: VaultOperationOptions,
    ) => ReturnType<HisnCore['unsealMessageWithMetadata']>;
  };
  /** Recovery Engine */
  readonly recovery: {
    recover: (
      username: string,
      recoveryKey: string,
      newPassword: string,
      allowWeak?: boolean,
    ) => ReturnType<HisnCore['recoverAccount']>;
  };
  /** Backup Engine */
  readonly backup: {
    export: (
      passphrase: string,
      profile?: KdfProfileId,
      ownerAuth?: AuthorityCredentials,
      options?: { allowWeakPassphrase?: boolean },
    ) => ReturnType<HisnCore['exportBackup']>;
    import: (
      bundle: BackupBundle,
      passphrase: string,
      ownerAuth?: AuthorityCredentials,
      optionsOrExternalCheckpoint?: SignedAuditCheckpoint | BackupImportOptions,
    ) => ReturnType<HisnCore['importBackup']>;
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

export const Hisn = {
  async create(options: HisnCreateOptions): Promise<HisnPlatform> {
    const core = new HisnCore({
      storage: options.storage,
      defaultKdfProfile: options.security?.kdf ?? 'standard',
      defaultCipherSuite: options.security?.cipherSuite ?? 'cascade-aes256gcmsiv-xchacha20poly1305',
      minPasswordLength: options.security?.minPasswordLength,
      expectedRootFingerprint: options.security?.expectedRootFingerprint,
      minManifestVersion: options.security?.minManifestVersion,
      requirePolicyConfig: options.security?.requirePolicyConfig,
      challengeStore: options.challengeStore,
    });
    if (options.policies) {
      for (const p of options.policies) {
        core.addPolicy(p);
      }
    }
    await core.init();

    return {
      accounts: {
        register: (input) => core.register(input),
        list: () => core.listAccounts(),
        endorse: (ownerAuth, username) => core.endorseAccount(ownerAuth, username),
        delete: (username, password, totpCode, ownerAuth) =>
          core.deleteAccount(username, password, totpCode, ownerAuth),
      },
      sessions: {
        login: (input) => core.login(input),
        verify: (token, requiredPermission, context) => core.verifyToken(token, requiredPermission, context),
        revoke: (token, signerAuth) => core.revokeToken(token, signerAuth),
        changePassword: (username, oldPassword, newPassword, totpCode, allowWeak) =>
          core.changePassword(username, oldPassword, newPassword, totpCode, allowWeak),
      },
      devices: {
        challenge: (username, deviceId, ttlSeconds) =>
          core.issueDeviceChallenge(username, deviceId, ttlSeconds),
        register: (username, password, deviceId, deviceEd25519PublicBase64Url, totpCode) =>
          core.registerDevice(username, password, deviceId, deviceEd25519PublicBase64Url, totpCode),
        revoke: (username, password, deviceId, totpCode) =>
          core.revokeDevice(username, password, deviceId, totpCode),
      },
      approvals: {
        issue: (ownerAuth, request) => core.issueOwnerApproval(ownerAuth, request),
      },
      permissions: {
        check: (input) =>
          core.checkPermission(input.session, input.permission, {
            resource: input.resource,
            action: input.action,
          }),
        setRole: (ownerAuth, targetUsername, role) => core.setRole(ownerAuth, targetUsername, role),
        listPolicies: () => core.listPolicies(),
        persistPolicies: (ownerAuth, policies) => core.persistPolicies(ownerAuth, policies),
      },
      totp: {
        beginEnrollment: (username, password, existingTotp) =>
          core.beginTotpEnrollment(username, password, existingTotp),
        confirmEnrollment: (username, password, confirmationCode, existingTotp) =>
          core.confirmTotpEnrollment(username, password, confirmationCode, existingTotp),
        enable: (username, password, existingTotp) => core.enableTotp(username, password, existingTotp),
        disable: (username, password, totpCode) => core.disableTotp(username, password, totpCode),
      },
      vault: {
        getSecret: (username, password, key, totpCode, opOptions) =>
          core.getSecret(username, password, key, totpCode, opOptions),
        getSecrets: (username, password, totpCode, opOptions) =>
          core.getSecrets(username, password, totpCode, opOptions),
        setSecret: (username, password, key, value, totpCode, opOptions) =>
          core.setSecret(username, password, key, value, totpCode, opOptions),
        deleteSecret: (username, password, key, totpCode, opOptions) =>
          core.deleteSecret(username, password, key, totpCode, opOptions),
        sealFor: (recipientUsername, message, sealOptions) =>
          core.sealForAccount(recipientUsername, message, sealOptions),
        unseal: (username, password, bundle, totpCode, opOptions) =>
          core.unsealMessage(username, password, bundle, totpCode, opOptions),
        unsealWithMetadata: (username, password, bundle, totpCode, opOptions) =>
          core.unsealMessageWithMetadata(username, password, bundle, totpCode, opOptions),
      },
      recovery: {
        recover: (username, recoveryKey, newPassword, allowWeak) =>
          core.recoverAccount(username, recoveryKey, newPassword, allowWeak),
      },
      backup: {
        export: (passphrase, profile, ownerAuth, exportOpts) =>
          core.exportBackup(passphrase, profile, ownerAuth, exportOpts),
        import: (bundle, passphrase, ownerAuth, optionsOrExternalCheckpoint) =>
          core.importBackup(bundle, passphrase, ownerAuth, optionsOrExternalCheckpoint),
      },
      audit: {
        list: () => core.getAuditLog(),
        checkpoint: () => core.getAuditCheckpoint(),
        createCheckpoint: (signerAuth) => core.createAuditCheckpoint(signerAuth),
        verify: (externalCheckpoint) => core.verifyAuditLog(externalCheckpoint),
        simulateTamper: () => core.simulateAuditTamper(),
        exportReport: (externalCheckpoint) => core.exportAuditReport(externalCheckpoint),
      },
      integrity: {
        verify: (externalCheckpoint) => core.verifyVaultIntegrity(externalCheckpoint),
        healthReport: (externalCheckpoint) => core.getSecurityHealthReport(externalCheckpoint),
        diagnostics: () => core.getDiagnostics(),
        wipe: (ownerAuth) => core.wipeVault(ownerAuth),
      },
    };
  },
};
