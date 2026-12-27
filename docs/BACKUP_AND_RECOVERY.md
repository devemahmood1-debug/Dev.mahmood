# Backup and Recovery — `hisn-auth` v0.4.0

## Encrypted Backups (`hisn-backup/v3`)

- `exportBackup(passphrase, kdfProfile)` requires a passphrase of at least 10 characters (recommend >= 16 random characters or a strong passphrase).
- The entire `VaultState` is encrypted with `cascade-aes256gcmsiv-xchacha20poly1305` under a fresh Argon2id + HKDF-SHA512 key (`backup:<vaultId>`), and accompanied by `integritySha512`.
- `importBackup(bundle, passphrase, ownerAuth?)` enforces strict verification order:
  1. `validateBackupBundleSchema(bundle)` (schema, keys, salt length, envelope shape).
  2. If the destination vault already has accounts, `ownerAuth` of the **current** root owner is mandatory.
  3. Constant-time `integritySha512` check.
  4. `assertValidKdfParams(bundle.kdf)` before running Argon2id (prevents DoS).
  5. AEAD decrypt with AAD `backup:<vaultId>`.
  6. `validateVaultStateSchema(restored)` + `restored.vaultId === bundle.vaultId`.
  7. Full `IntegrityEngine.verify()` (root pin, manifest, `minManifestVersion`, audit chain, checkpoint, revocation consistency).

## Account Recovery Keys

- Generated at registration (`HISN-...`) and stored wrapped as `recoveryWrap`.
- `recoverAccount(username, recoveryKey, newPassword)` decrypts the account DEK, re-wraps it with the new password, **rotates to a brand-new recovery key**, clears lockout state, and increments `tokenVersion` (invalidating all prior sessions).
- Store recovery keys offline; losing both the password and the recovery key permanently prevents decrypting account secrets.
