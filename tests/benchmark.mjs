/**
 * Reproducible micro-benchmark for HISN cryptographic primitives (single-thread Node.js).
 * Prints honest measured timings for the current host hardware without claiming external baselines.
 */

import { pathToFileURL } from 'node:url';
import path from 'node:path';

const coreUrl = pathToFileURL(path.resolve('dist-lib/src/core/index.js')).href;
const {
  HisnCore,
  MemoryStorageAdapter,
  KDF_PROFILES,
  derivePasswordKeys,
  encryptEnvelope,
  decryptEnvelope,
  generateHybridIdentityKeys,
  hybridSign,
  hybridVerify,
  hybridKemEncapsulate,
  hybridKemDecapsulate,
  randomBytes,
  utf8ToBytes,
} = await import(coreUrl);

function median(values) {
  const s = [...values].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
}

async function bench(label, runs, fn) {
  const times = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    await fn();
    times.push(performance.now() - t0);
  }
  const med = median(times);
  console.log(`${label.padEnd(48)} median=${med.toFixed(2)}ms  min=${Math.min(...times).toFixed(2)}ms  max=${Math.max(...times).toFixed(2)}ms  (n=${runs})`);
}

console.log(`HISN Benchmark — Node ${process.version} on ${process.platform}/${process.arch}\n`);

const salt = randomBytes(32);
await bench('Argon2id + HKDF (interactive 16 MiB)', 3, () =>
  derivePasswordKeys('Bench!Pass#2026', salt, KDF_PROFILES.interactive, 'bench'),
);
await bench('Argon2id + HKDF (standard 64 MiB)', 2, () =>
  derivePasswordKeys('Bench!Pass#2026', salt, KDF_PROFILES.standard, 'bench'),
);

let keys;
await bench('Hybrid Keygen (Ed25519+ML-DSA-87+X25519+ML-KEM)', 3, () => {
  keys = generateHybridIdentityKeys();
});

const msg = utf8ToBytes('hisn-benchmark-payload-' + 'x'.repeat(256));
let sigs;
await bench('Hybrid Sign (Ed25519 + ML-DSA-87)', 5, () => {
  sigs = hybridSign(msg, keys.ed25519Secret, keys.mlDsa87Secret);
});
await bench('Hybrid Verify (Ed25519 + ML-DSA-87)', 5, () => {
  hybridVerify(msg, sigs.ed25519Sig, sigs.mlDsa87Sig, keys.ed25519Public, keys.mlDsa87Public);
});

let encap;
await bench('Hybrid KEM Encap (X25519 + ML-KEM-1024)', 5, () => {
  encap = hybridKemEncapsulate(keys.x25519Public, keys.mlKem1024Public);
});
await bench('Hybrid KEM Decap (X25519 + ML-KEM-1024)', 5, () => {
  hybridKemDecapsulate(
    encap.ephemeralX25519Public,
    encap.mlKem1024Ciphertext,
    keys.x25519Secret,
    keys.mlKem1024Secret,
  );
});

const aeadKeys = { aesSivKey: randomBytes(32), xchachaKey: randomBytes(32) };
const pt4k = randomBytes(4096);
let env;
await bench('Cascade AEAD Encrypt (4 KiB)', 20, () => {
  env = encryptEnvelope(pt4k, aeadKeys, 'bench', 'cascade-aes256gcmsiv-xchacha20poly1305');
});
await bench('Cascade AEAD Decrypt (4 KiB)', 20, () => {
  decryptEnvelope(env, aeadKeys, 'bench');
});

const mem = new MemoryStorageAdapter();
const core = new HisnCore({ storage: mem, defaultKdfProfile: 'interactive' });
const reg = await core.register({ username: 'bench_owner', password: 'Bench!Owner#2026' });
const stateSnap = await mem.read();

await bench('Session Verify (hybrid + manifest)', 5, () => core.verifyToken(reg.sessionToken));
await bench('Vault Integrity Verify (1 account)', 5, () => core.verifyVaultIntegrity());
await bench('MemoryStorage write (1 account)', 10, () => mem.write(stateSnap));
await bench('MemoryStorage read + schema validate', 10, () => mem.read());

const memUsage = process.memoryUsage();
console.log(
  `\nMemory snapshot: rss=${(memUsage.rss / 1024 / 1024).toFixed(1)} MiB  heapUsed=${(memUsage.heapUsed / 1024 / 1024).toFixed(1)} MiB`,
);
