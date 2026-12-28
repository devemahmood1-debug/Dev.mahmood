/**
 * @license
 * SPDX-License-Identifier: MIT
 *
 * HISN 2.0 Modular SDK Facade (`Hisn.create()`).
 * Exposes independent domain engines over the verified `HisnCore` engine
 * without breaking backwards compatibility or forcing any UI framework dependency.
 */
import { HisnCore, } from './engine.js';
export const Hisn = {
    async create(options) {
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
                delete: (username, password, totpCode, ownerAuth) => core.deleteAccount(username, password, totpCode, ownerAuth),
            },
            sessions: {
                login: (input) => core.login(input),
                verify: (token, requiredPermission, context) => core.verifyToken(token, requiredPermission, context),
                revoke: (token, signerAuth) => core.revokeToken(token, signerAuth),
                changePassword: (username, oldPassword, newPassword, totpCode, allowWeak) => core.changePassword(username, oldPassword, newPassword, totpCode, allowWeak),
            },
            devices: {
                challenge: (username, deviceId, ttlSeconds) => core.issueDeviceChallenge(username, deviceId, ttlSeconds),
                register: (username, password, deviceId, deviceEd25519PublicBase64Url, totpCode) => core.registerDevice(username, password, deviceId, deviceEd25519PublicBase64Url, totpCode),
                revoke: (username, password, deviceId, totpCode) => core.revokeDevice(username, password, deviceId, totpCode),
            },
            approvals: {
                issue: (ownerAuth, request) => core.issueOwnerApproval(ownerAuth, request),
            },
            permissions: {
                check: (input) => core.checkPermission(input.session, input.permission, {
                    resource: input.resource,
                    action: input.action,
                }),
                setRole: (ownerAuth, targetUsername, role) => core.setRole(ownerAuth, targetUsername, role),
                listPolicies: () => core.listPolicies(),
                persistPolicies: (ownerAuth, policies) => core.persistPolicies(ownerAuth, policies),
            },
            totp: {
                beginEnrollment: (username, password, existingTotp) => core.beginTotpEnrollment(username, password, existingTotp),
                confirmEnrollment: (username, password, confirmationCode, existingTotp) => core.confirmTotpEnrollment(username, password, confirmationCode, existingTotp),
                enable: (username, password, existingTotp) => core.enableTotp(username, password, existingTotp),
                disable: (username, password, totpCode) => core.disableTotp(username, password, totpCode),
            },
            vault: {
                getSecret: (username, password, key, totpCode, opOptions) => core.getSecret(username, password, key, totpCode, opOptions),
                getSecrets: (username, password, totpCode, opOptions) => core.getSecrets(username, password, totpCode, opOptions),
                setSecret: (username, password, key, value, totpCode, opOptions) => core.setSecret(username, password, key, value, totpCode, opOptions),
                deleteSecret: (username, password, key, totpCode, opOptions) => core.deleteSecret(username, password, key, totpCode, opOptions),
                sealFor: (recipientUsername, message, sealOptions) => core.sealForAccount(recipientUsername, message, sealOptions),
                unseal: (username, password, bundle, totpCode, opOptions) => core.unsealMessage(username, password, bundle, totpCode, opOptions),
                unsealWithMetadata: (username, password, bundle, totpCode, opOptions) => core.unsealMessageWithMetadata(username, password, bundle, totpCode, opOptions),
            },
            recovery: {
                recover: (username, recoveryKey, newPassword, allowWeak) => core.recoverAccount(username, recoveryKey, newPassword, allowWeak),
            },
            backup: {
                export: (passphrase, profile, ownerAuth, exportOpts) => core.exportBackup(passphrase, profile, ownerAuth, exportOpts),
                import: (bundle, passphrase, ownerAuth, optionsOrExternalCheckpoint) => core.importBackup(bundle, passphrase, ownerAuth, optionsOrExternalCheckpoint),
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
