// One timed operation is the complete lifetime of one AES-256-GCM key.
import assert from 'node:assert/strict';
import { createCipheriv, webcrypto } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { cpus } from 'node:os';
import { join } from 'node:path';
import { createAES } from '../src/aes.js';
import { aesJS } from '../src/aes-js.js';
import { aesWasm } from '../src/aes-wasm.js';
import { prepareModules } from '../src/prepare.js';
import { loadModules } from '../tools/modules.mjs';
import { fixture, verifyBytes } from './cases.mjs';
import { measureRuns, selectComparisons } from './measure.mjs';
import { referenceEntries, referenceMetadata, loadReferences } from './references.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
const pair = process.env.BENCH_COMPARE || 'jsVsNoble';
const control = pair === 'wasmInstancesVsPrepared' || pair === 'wasmVsPriorModules';
assert(control || ['jsVsNoble', 'jsVsNative', 'wasmVsAwasm', 'wasmVsNative'].includes(pair), 'Select one GCM lifetime comparison');
const comparison = control ? { name: pair, candidate: 'wasm', baseline: 'prepared' } : selectComparisons([pair])[0];
const reuse = pair === 'wasmInstancesVsPrepared' || process.env.BENCH_WASM_INSTANCES === '1';
const reverse = process.env.BENCH_REVERSE === '1';
assert(!reuse || (comparison.candidate === 'wasm' && pair !== 'wasmVsPriorModules'), 'Choose one Wasm setup policy');
const messages = Number(process.env.BENCH_MESSAGES_PER_KEY || 1);
assert(Number.isInteger(messages) && messages >= 1 && messages <= 256, 'Use 1–256 messages per key');
const samples = Number(process.env.BENCH_SAMPLES || 15);
const duration = Number(process.env.BENCH_MS || 65);
const warmup = Number(process.env.BENCH_WARMUP_MS || 550);
const size = 4096, capacity = 65536;
const { key, input, iv12, aad } = fixture(256, size);
const nonces = Array.from({ length: messages }, (_, index) => {
  const nonce = iv12.slice();
  new DataView(nonce.buffer).setUint32(8, index);
  return nonce;
});
const entries = referenceEntries([comparison.baseline]);
const references = referenceMetadata(entries);
const libraries = await loadReferences(entries);
function wasmOptions(directory, reuseInstances) {
  const modules = loadModules(directory);
  if (!reuseInstances) return { backend: aesWasm, capacity, modules: prepareModules(modules) };
  const memory = new WebAssembly.Memory({ initial: 2, maximum: 2 }), instances = { memory };
  for (const [name, bytes] of Object.entries(modules)) {
    if (name === 'forwardSimd' || (name.endsWith('Simd') && !WebAssembly.validate(bytes))) continue;
    instances[name] = new WebAssembly.Instance(new WebAssembly.Module(bytes), { e: { m: memory } });
  }
  return { backend: aesWasm, capacity, instances };
}
if (pair === 'wasmVsPriorModules') assert(process.env.BENCH_PRIOR_BUILD, 'Set BENCH_PRIOR_BUILD to the other audited build');
let simd;

function nativeEncrypt(key, nonce) {
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(input), cipher.final(), cipher.getAuthTag()]);
}

function makeLifetime(name) {
  const material = key.slice();
  const counter = new DataView(material.buffer);
  const outputs = new Array(messages);
  let encryptBatch;
  if (name === comparison.candidate || (control && name === 'prepared')) {
    const options = name === 'js' ? { backend: aesJS, capacity } : wasmOptions(
      name === 'prepared' && pair === 'wasmVsPriorModules' ? process.env.BENCH_PRIOR_BUILD : dir, name === 'wasm' && reuse);
    for (let i = 0; i < messages; i++) outputs[i] = new Uint8Array(size + 16);
    encryptBatch = () => {
      const context = createAES(material, options);
      simd = context.simd;
      let written = 0;
      try {
        for (let i = 0; i < messages; i++) written += context.gcmEncrypt(nonces[i], input, outputs[i], aad);
      } finally {
        context.destroy();
      }
      return written;
    };
  } else {
    const encrypt = name === 'native' ? nativeEncrypt :
      (key, nonce) => libraries[name].gcm(key, nonce, aad).encrypt(input);
    encryptBatch = () => {
      let written = 0;
      for (let i = 0; i < messages; i++) {
        outputs[i] = encrypt(material, nonces[i]);
        written += outputs[i].length;
      }
      return written;
    };
  }
  // Distinct deterministic key material per batch, identical sequence on both
  // sides; the two reserved keys exercise the same loop outside the timer.
  let sequence = 0;
  function runAt(id) {
    counter.setUint32(28, id);
    return encryptBatch();
  }
  return {
    name,
    fn() {
      if (++sequence >= 0xffffffff) throw new Error('Benchmark key sequence exhausted');
      return runAt(sequence);
    },
    verify(id, expected) {
      assert.equal(runAt(id), messages * (size + 16), name + ' batch length');
      for (let i = 0; i < messages; i++) verifyBytes(name + ' message ' + i, outputs[i], expected[i]);
    }
  };
}

const runs = [comparison.baseline, comparison.candidate].map(makeLifetime);
async function verify(id) {
  const material = key.slice();
  new DataView(material.buffer).setUint32(28, id);
  const oracleKey = await webcrypto.subtle.importKey('raw', material, 'AES-GCM', false, ['encrypt']);
  const expected = [];
  for (const iv of nonces) {
    const result = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, oracleKey, input);
    expected.push(new Uint8Array(result));
  }
  for (const run of runs) run.verify(id, expected);
}

await verify(0);
const startedAt = Date.now();
const measurement = measureRuns(runs, { samples, duration, warmup, reverse, comparisons: [comparison] });
const finishedAt = Date.now();
await verify(0xffffffff);
const report = {
  engine: process.version, platform: process.platform, arch: process.arch, cpu: cpus()[0]?.model,
  openssl: process.versions.openssl, references, size, keyBits: 256, capacity, simd,
  messagesPerKey: messages, samples, sampleMilliseconds: duration, warmupMilliseconds: warmup,
  reusedInstances: reuse, reverse,
  startedAt, finishedAt, policy: 'ns per fresh key, including all messages and public cleanup; prepared Wasm code; ' +
    'cipherlet reuses caller outputs; references allocate complete ciphertext and tag per message; no forced GC',
  ...measurement
};
writeFileSync(join(dir, 'gcm-lifetime-' + pair + '-' + messages + '.json'), JSON.stringify(report, null, 2) + '\n');
const stats = measurement.comparisons[pair];
console.log(`${messages} message(s)/key: ${pair} ${stats.median.toFixed(2)}x [${stats.lower95.toFixed(2)}, ${stats.upper95.toFixed(2)}]; ` +
  `median µs/key ${comparison.candidate} ${(measurement.ns[comparison.candidate] / 1000).toFixed(1)}, ` +
  `${comparison.baseline} ${(measurement.ns[comparison.baseline] / 1000).toFixed(1)}; ${stats.stable ? 'stable' : 'noisy'} spread`);
