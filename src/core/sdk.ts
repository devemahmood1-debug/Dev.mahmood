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
import {
  AccountRole,
  BackupBundle,
  CipherSuiteId,
  KdfProfileId,
  Permission,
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
    verify: (token: string, requiredPermission?: Permission) => ReturnType<HisnCore['verifyToken']>;
    revoke: (token: string) => ReturnType<HisnCore['revokeToken']>;
    changePassword: (
      username: string,
      oldPassword: string,
      newPassword: string,
      totpCode?: string,
      allowWeak?: boolean,
    ) => ReturnType<HisnCore['changePassword']>;
  };
  /** Authorization Engine (RBAC + ABAC, strict Default Deny) */
  readonly permissions: {
    check: (
      input: {
        session: string;
        permission: string;
        resource?: string;
        action?: string;
        deviceId?: string;
        mfaAuthenticated?: boolean;
      },
    ) => Promise<AccessDecision>;
    setRole: (
      ownerAuth: AuthorityCredentials,
      targetUsername: string,
      role: AccountRole,
    ) => ReturnType<HisnCore['setRole']>;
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
    setSecret: (
      username: string,
      password: string,
      key: string,
      value: string,
      totpCode?: string,
    ) => ReturnType<HisnCore['setSecret']>;
    deleteSecret: (
      username: string,
      password: string,
      key: string,
      totpCode?: string,
    ) => ReturnType<HisnCore['deleteSecret']>;
    sealFor: (recipientUsername: string, message: string) => ReturnType<HisnCore['sealForAccount']>;
    unseal: (
      username: string,
      password: string,
      bundle: SealedMessageBundle,
      totpCode?: string,
    ) => ReturnType<HisnCore['unsealMessage']>;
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
    export: (passphrase: string, profile?: KdfProfileId) => ReturnType<HisnCore['exportBackup']>;
    import: (
      bundle: BackupBundle,
      passphrase: string,
      ownerAuth?: AuthorityCredentials,
    ) => ReturnType<HisnCore['importBackup']>;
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

export const Hisn = {
  async create(options: HisnCreateOptions): Promise<HisnPlatform> {
    const core = new HisnCore({
      storage: options.storage,
      defaultKdfProfile: options.security?.kdf ?? 'standard',
      defaultCipherSuite: options.security?.cipherSuite ?? 'cascade-aes256gcmsiv-xchacha20poly1305',
      minPasswordLength: options.security?.minPasswordLength,
      expectedRootFingerprint: options.security?.expectedRootFingerprint,
      minManifestVersion: options.security?.minManifestVersion,
    });
    if (options.policies) {
      for (const p of options.policies) {
        core.addPolicy(p);
      }
    }
    await core.init();

    return {
      core,
      accounts: {
        register: (input) => core.register(input),
        list: () => core.listAccounts(),
        endorse: (ownerAuth, username) => core.endorseAccount(ownerAuth, username),
        delete: (username, password, totpCode, ownerAuth) =>
          core.deleteAccount(username, password, totpCode, ownerAuth),
      },
      sessions: {
        login: (input) => core.login(input),
        verify: (token, requiredPermission) => core.verifyToken(token, requiredPermission),
        revoke: (token) => core.revokeToken(token),
        changePassword: (username, oldPassword, newPassword, totpCode, allowWeak) =>
          core.changePassword(username, oldPassword, newPassword, totpCode, allowWeak),
      },
      permissions: {
        check: (input) =>
          core.checkPermission(input.session, input.permission, {
            resource: input.resource,
            action: input.action,
            deviceId: input.deviceId,
            mfaAuthenticated: input.mfaAuthenticated,
          }),
        setRole: (ownerAuth, targetUsername, role) => core.setRole(ownerAuth, targetUsername, role),
        addPolicy: (policy) => core.addPolicy(policy),
        removePolicy: (policyId) => core.removePolicy(policyId),
        listPolicies: () => core.policy.listPolicies(),
      },
      totp: {
        enable: (username, password, existingTotp) => core.enableTotp(username, password, existingTotp),
        disable: (username, password, totpCode) => core.disableTotp(username, password, totpCode),
      },
      vault: {
        getSecrets: (username, password, totpCode) => core.getSecrets(username, password, totpCode),
        setSecret: (username, password, key, value, totpCode) =>
          core.setSecret(username, password, key, value, totpCode),
        deleteSecret: (username, password, key, totpCode) =>
          core.deleteSecret(username, password, key, totpCode),
        sealFor: (recipientUsername, message) => core.sealForAccount(recipientUsername, message),
        unseal: (username, password, bundle, totpCode) =>
          core.unsealMessage(username, password, bundle, totpCode),
      },
      recovery: {
        recover: (username, recoveryKey, newPassword, allowWeak) =>
          core.recoverAccount(username, recoveryKey, newPassword, allowWeak),
      },
      backup: {
        export: (passphrase, profile) => core.exportBackup(passphrase, profile),
        import: (bundle, passphrase, ownerAuth) => core.importBackup(bundle, passphrase, ownerAuth),
      },
      audit: {
        list: () => core.getAuditLog(),
        checkpoint: () => core.getAuditCheckpoint(),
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
