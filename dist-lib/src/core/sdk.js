/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Modular SDK Facade (`Hisn.create()`).
 * Exposes independent domain engines over the verified `HisnCore` engine
 * without breaking backwards compatibility or forcing any UI framework dependency.
 */
import { HisnCore } from './engine.js';
export const Hisn = {
    async create(options) {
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
                delete: (username, password, totpCode, ownerAuth) => core.deleteAccount(username, password, totpCode, ownerAuth),
            },
            sessions: {
                login: (input) => core.login(input),
                verify: (token, requiredPermission) => core.verifyToken(token, requiredPermission),
                revoke: (token) => core.revokeToken(token),
                changePassword: (username, oldPassword, newPassword, totpCode, allowWeak) => core.changePassword(username, oldPassword, newPassword, totpCode, allowWeak),
            },
            permissions: {
                check: (input) => core.checkPermission(input.session, input.permission, {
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
                setSecret: (username, password, key, value, totpCode) => core.setSecret(username, password, key, value, totpCode),
                deleteSecret: (username, password, key, totpCode) => core.deleteSecret(username, password, key, totpCode),
                sealFor: (recipientUsername, message) => core.sealForAccount(recipientUsername, message),
                unseal: (username, password, bundle, totpCode) => core.unsealMessage(username, password, bundle, totpCode),
            },
            recovery: {
                recover: (username, recoveryKey, newPassword, allowWeak) => core.recoverAccount(username, recoveryKey, newPassword, allowWeak),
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
