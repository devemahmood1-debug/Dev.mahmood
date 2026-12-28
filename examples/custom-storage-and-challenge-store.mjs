/**
 * Runnable example demonstrating a custom atomic `ChallengeStore` implementing `consumeIf()`
 * and `HisnCore` integration for DeviceProof login verification.
 * Run with: node examples/custom-storage-and-challenge-store.mjs
 */

import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';

const coreUrl = pathToFileURL(path.resolve('dist-lib/src/core/index.js')).href;
const {
  HisnCore,
  MemoryStorageAdapter,
  bytesToBase64Url,
  canonicalDeviceProofMessage,
  randomBytes,
} = await import(coreUrl);

class MapAtomicChallengeStore {
  #entries = new Map();

  save(digest, meta) {
    if (this.#entries.has(digest)) {
      throw new Error('Duplicate active challenge');
    }
    this.#entries.set(digest, { ...meta });
  }

  consumeIf(digest, nowSec, predicate) {
    const entry = this.#entries.get(digest);
    if (!entry || entry.expiresAt <= nowSec) return null;
    const snapshot = { ...entry };
    if (predicate(snapshot) !== true) return null;
    if (this.#entries.get(digest) !== entry) return null;
    this.#entries.delete(digest);
    return snapshot;
  }
}

const challengeStore = new MapAtomicChallengeStore();
const core = new HisnCore({
  storage: new MemoryStorageAdapter(),
  challengeStore,
  defaultKdfProfile: 'interactive',
});

const pw = process.env.HISN_DEMO_PW || 'Device!Demo#Pass2026';
await core.register({ username: 'bob', password: pw });

const devPriv = randomBytes(32);
const devPub = bytesToBase64Url(ed25519.getPublicKey(devPriv));
await core.registerDevice('bob', pw, 'workstation', devPub);

const ch = await core.issueDeviceChallenge('bob', 'workstation');
const msg = canonicalDeviceProofMessage(ch.vaultId, ch.challengeId, ch.deviceId, ch.challenge, ch.expiresAt);
const proof = {
  challengeId: ch.challengeId,
  deviceId: 'workstation',
  challenge: ch.challenge,
  expiresAt: ch.expiresAt,
  signature: bytesToBase64Url(ed25519.sign(msg, devPriv)),
};

const login = await core.login({ username: 'bob', password: pw, deviceProof: proof });
console.log({
  username: login.account.username,
  verifiedDeviceId: login.claims.deviceId,
  mfa: Boolean(login.claims.mfa),
});
