// Complete AES-GCM encryptions using two independently retained keys.
import assert from 'node:assert/strict';
import { createCipheriv, webcrypto } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createAES } from '../src/aes.js';
import { aesWasm } from '../src/aes-wasm.js';
import { loadModules } from '../tools/modules.mjs';
import { fixture } from './cases.mjs';
import { measureRuns } from './measure.mjs';
import { referenceEntries, referenceMetadata, loadReferences } from './references.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
const size = Number(process.env.BENCH_SIZE || 4096);
const burst = Number(process.env.BENCH_KEY_BURST || 1); // 0 keeps calling one resident key
const pair = process.env.BENCH_COMPARE || 'sharedVsExclusive';
const baseline = { sharedVsExclusive: 'exclusive', sharedVsAwasm: 'awasm', sharedVsNative: 'native' }[pair];
assert(baseline && dir && Number.isInteger(size) && size >= 0 && size <= 65536);
assert(Number.isSafeInteger(burst) && burst >= 0);
const options = { samples: Number(process.env.BENCH_SAMPLES || 15), duration: Number(process.env.BENCH_MS || 65),
  warmup: Number(process.env.BENCH_WARMUP_MS || 550), reverse: process.env.BENCH_REVERSE === '1',
  comparisons: [{ name: pair, baseline, candidate: 'shared' }] };
const { key, input, aad } = fixture(256, size);
const keys = [key, key.slice()]; keys[1][0] ^= 255;
const modules = Object.fromEntries(Object.entries(loadModules(dir)).filter(([name, bytes]) =>
  name !== 'forwardSimd' && (!name.endsWith('Simd') || WebAssembly.validate(bytes)))
  .map(([name, bytes]) => [name, new WebAssembly.Module(bytes)]));
const entries = referenceEntries([baseline]);
const references = referenceMetadata(entries), libs = await loadReferences(entries);
const oracleKeys = await Promise.all(keys.map(k => webcrypto.subtle.importKey('raw', k, 'AES-GCM', false, ['encrypt'])));
function slot(mode) {
  const memory = new WebAssembly.Memory({ initial: 2, maximum: 2 }), result = { mode, memory };
  for (const [name, code] of Object.entries(modules)) result[name] = new WebAssembly.Instance(code, { e: { m: memory } });
  return result;
}
function run(name) {
  const shared = name === 'shared' && slot('shared');
  const contexts = shared || name === 'exclusive' ? keys.map(k => createAES(k, { backend: aesWasm,
    instances: shared || slot('exclusive'), capacity: 65536 })) : [];
  // Both slots exist even in the resident-key control. Choose identical IVs and
  // keys on both sides, with a new IV for every measured call to a given key.
  const iv = new Uint8Array(12), counter = new DataView(iv.buffer);
  const outputs = keys.map(() => new Uint8Array(size + 16));
  let sequence = 0;
  function encrypt(index, serial) {
    counter.setUint32(8, serial);
    if (contexts.length) return contexts[index].gcmEncrypt(iv, input, outputs[index], aad);
    if (name === 'awasm') outputs[index] = libs.awasm.gcm(keys[index], iv, aad).encrypt(input);
    else {
      const cipher = createCipheriv('aes-256-gcm', keys[index], iv);
      cipher.setAAD(aad);
      outputs[index] = Buffer.concat([cipher.update(input), cipher.final(), cipher.getAuthTag()]);
    }
    return outputs[index].length;
  }
  return { name, simd: contexts[0]?.simd,
    fn() {
      if (++sequence >= 0xfffffffc) throw new Error('benchmark IV sequence exhausted');
      return encrypt(burst ? Math.floor((sequence - 1) / burst) % 2 : 0, sequence);
    },
    async check(serial) {
      for (let i = 0; i < keys.length; i++) {
        assert.equal(encrypt(i, serial + i), size + 16);
        const expected = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, oracleKeys[i], input);
        assert.deepEqual(Buffer.from(outputs[i]), Buffer.from(expected));
      }
    },
    destroy() { contexts.forEach(c => c.destroy()); }
  };
}
const runs = [run(baseline), run('shared')];
try {
  for (const r of runs) await r.check(0xfffffffc);
  const measurement = measureRuns(runs, options);
  for (const r of runs) await r.check(0xfffffffe);
  const report = { engine: process.version, platform: process.platform, arch: process.arch, openssl: process.versions.openssl,
    size, burst, pair, simd: runs[1].simd, options, references, ...measurement };
  writeFileSync(join(dir, 'shared-keys.json'), JSON.stringify(report, null, 2) + '\n');
  const s = measurement.comparisons[pair];
  console.log(size, 'bytes, key burst', burst, pair, s.median.toFixed(3), '[' + s.lower95.toFixed(3) + ', ' + s.upper95.toFixed(3) + ']');
} finally {
  runs.forEach(r => r.destroy());
}
