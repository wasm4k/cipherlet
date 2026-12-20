// Measure the shipped one-direction APIs, including their normal JS input/output paths.
import assert from 'node:assert/strict';
import { createCipheriv, webcrypto } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createAESCipher } from '../src/aes-wasm-session.js';
import { createChaCha20Xor } from '../src/chacha20-wasm-xor.js';
import { createAES } from '../src/aes.js';
import { aesWasm } from '../src/aes-wasm.js';
import { createChaCha20 } from '../src/chacha20.js';
import { chachaWasm } from '../src/chacha-wasm.js';
import { loadModules, loadChaChaModules } from '../tools/modules.mjs';
import { fixture, verifyBytes } from './cases.mjs';
import { measureRuns } from './measure.mjs';
import { referenceEntries, referenceMetadata, loadReferences } from './references.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR, pair = process.env.BENCH_COMPARE || 'sessionVsGeneral';
const baseline = { sessionVsGeneral: 'general', sessionVsAwasm: 'awasm', sessionVsNative: 'native' }[pair];
assert(baseline && dir, 'Choose a session comparison and an audited build');
const options = { samples: Number(process.env.BENCH_SAMPLES || 15), duration: Number(process.env.BENCH_MS || 80),
  warmup: Number(process.env.BENCH_WARMUP_MS || 650), reverse: process.env.BENCH_REVERSE === '1',
  comparisons: [{ name: pair, candidate: 'session', baseline }] };
const entries = referenceEntries([baseline]);
if (entries.awasm) entries.awasm.backends = { cbc: 'aes_cbc', gcm: 'aes_gcm', xor: 'chacha20' };
const references = referenceMetadata(entries), libraries = await loadReferences(entries);
const aes = loadModules(dir), chacha = loadChaChaModules(dir), results = [];
assert(aes.ctrSimd && chacha.chachaSimd && WebAssembly.validate(chacha.chachaSimd), 'Build for SIMD');

function native(mode, key, iv, input, aad) {
  let name = 'aes-256-' + mode, nonce = iv;
  if (mode === 'xor') {
    name = 'chacha20'; nonce = new Uint8Array(16); nonce.set(iv, 4);
  }
  const cipher = createCipheriv(name, key, nonce);
  if (mode === 'gcm') cipher.setAAD(aad);
  const parts = [cipher.update(input), cipher.final()];
  if (mode === 'gcm') parts.push(cipher.getAuthTag());
  return Buffer.concat(parts);
}

function side(name, mode, data) {
  const { key, input, aad } = data, iv = mode === 'cbc' ? data.iv16.slice() : data.iv12.slice();
  const view = new DataView(iv.buffer), output = new Uint8Array(input.length + (mode === 'xor' ? 0 : 16));
  let context, encrypt, serial = 0;
  if (name === 'session' || name === 'general') {
    const scoped = name === 'session';
    if (mode === 'xor') {
      context = scoped ? createChaCha20Xor(key, { modules: { chacha: chacha.chacha, chachaSimd: chacha.chachaSimd } }) :
        createChaCha20(key, { backend: chachaWasm, modules: chacha });
      encrypt = () => context.xor(iv, input, output);
    } else {
      const modules = mode === 'cbc' ? { aes: aes.aes } :
        { aes: aes.aes, ctr: aes.ctr, ghash: aes.ghash, ctrSimd: aes.ctrSimd };
      context = scoped ? createAESCipher(mode, key, { modules }) :
        createAES(key, { backend: aesWasm, modules: aes, gcm: mode === 'gcm' });
      const operation = scoped ? context.encrypt : context[mode + 'Encrypt'];
      encrypt = mode === 'cbc' ? () => operation(iv, input, output) : () => operation(iv, input, output, aad);
    }
  } else if (name === 'awasm') {
    const lib = libraries.awasm;
    if (mode === 'cbc') encrypt = () => lib.cbc(key, iv).encrypt(input, output);
    else if (mode === 'xor') encrypt = () => lib.chacha20(key, iv).encrypt(input, output);
    else encrypt = () => lib.gcm(key, iv, aad).encrypt(input);
  } else encrypt = () => native(mode, key, iv, input, aad);
  function setIV(sequence) { view.setUint32(iv.length - 4, sequence); }
  return { name, simd: context?.simd,
    fn() {
      if (++serial >= 0xfffffffe) throw new Error('benchmark IV sequence exhausted');
      setIV(serial); return encrypt();
    },
    async check(sequence) {
      setIV(sequence);
      let expected = native(mode, key, iv, input, aad);
      if (mode !== 'xor') {
        const algorithm = { name: 'AES-' + mode.toUpperCase(), iv, additionalData: aad };
        const imported = await webcrypto.subtle.importKey('raw', key, algorithm, false, ['encrypt']);
        verifyBytes('SubtleCrypto', new Uint8Array(await webcrypto.subtle.encrypt(algorithm, imported, input)), expected);
      }
      const value = encrypt();
      verifyBytes(name, typeof value === 'number' ? output.subarray(0, value) : value, expected);
    },
    destroy() { context?.destroy(); }
  };
}

for (const size of (process.env.BENCH_SIZES || '64,4096').split(',').map(Number)) {
  for (const mode of ['cbc', 'gcm', 'xor']) {
    const data = fixture(256, size), runs = [side(baseline, mode, data), side('session', mode, data)];
    try {
      for (const run of runs) await run.check(0xfffffffe);
      const measurement = measureRuns(runs, options);
      for (const run of runs) await run.check(0xffffffff);
      results.push({ size, mode, simd: runs[1].simd, ...measurement });
      console.log(size, mode, pair, measurement.comparisons[pair].median.toFixed(3));
    } finally { runs.forEach(run => run.destroy()); }
  }
}
writeFileSync(join(dir, 'wasm-sessions.json'), JSON.stringify({
  engine: process.version, platform: process.platform, arch: process.arch, openssl: process.versions.openssl,
  options, references, results
}, null, 2) + '\n');
