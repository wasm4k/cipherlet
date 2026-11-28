// Warm public-API throughput. Prepared keys are retained by crypto-4k; reference
// APIs perform their own documented per-message setup. Binary loading is untimed.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createCipheriv } from 'node:crypto';
import { cpus } from 'node:os';
import lib from '../src/index.js';
import { loadModules } from '../tools/modules.mjs';
import { measureRuns, selectComparisons } from './measure.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
const comparisons = selectComparisons(process.env.BENCH_COMPARE?.split(','));
const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
if (names.includes('awasm')) assert(process.env.AWASM_NOBLE, 'Set AWASM_NOBLE to the compiled wasm.js entry');
const noble = names.includes('noble') ? await import(pathToFileURL(resolve(process.env.NOBLE_CIPHERS || 'references/noble-ciphers/src/aes.ts'))) : null;
const awasm = names.includes('awasm') ? await import(pathToFileURL(resolve(process.env.AWASM_NOBLE))) : null;
const modules = loadModules(dir), scalarModules = { ...modules };
delete scalarModules.ctrSimd;
const samples = Number(process.env.BENCH_SAMPLES || 15), duration = Number(process.env.BENCH_MS || 100);
const sizes = (process.env.BENCH_SIZES || '16,1024,16384,65536,1048576').split(',').map(Number);
const capacity = Number(process.env.BENCH_CAPACITY || Math.max(...sizes));
assert(capacity >= Math.max(...sizes), 'BENCH_CAPACITY must cover every input');
const keyBits = Number(process.env.BENCH_KEY_BITS || 256);
assert([128, 192, 256].includes(keyBits), 'BENCH_KEY_BITS must be 128, 192, or 256');
const key = new Uint8Array(keyBits / 8).fill(37), iv16 = new Uint8Array(16).fill(81), iv12 = iv16.subarray(0, 12), aad = new Uint8Array(32).fill(7);
const contexts = Object.fromEntries(names.filter(name => ['js', 'scalar', 'wasm'].includes(name)).map(name => [name, lib.createAES(key, {
  backend: name === 'js' ? 'js' : 'wasm', modules: name === 'scalar' ? scalarModules : modules, capacity
})]));
if (process.env.BENCH_VARIANT_GATE === '1') assert(contexts.wasm?.simd, 'Build with --features=simd128 and select wasmVsScalar for the variant gate');
const results = [];
for (const size of sizes) {
  const input = new Uint8Array(size).fill(0x63);
  for (const mode of (process.env.BENCH_MODES || 'ctr,cbc,gcm').split(',')) {
    const iv = mode === 'gcm' ? iv12 : iv16;
    const cipher = createCipheriv('aes-' + keyBits + '-' + mode, key, iv);
    if (mode === 'gcm') cipher.setAAD(aad);
    const chunks = [cipher.update(input), cipher.final()];
    if (mode === 'gcm') chunks.push(cipher.getAuthTag());
    const ciphertext = Buffer.concat(chunks);
    for (const direction of (process.env.BENCH_DIRECTIONS || 'encrypt,decrypt').split(',')) {
      const source = direction === 'encrypt' ? input : ciphertext;
      const expected = direction === 'encrypt' ? ciphertext : input;
      const runs = names.map(name => {
        const out = new Uint8Array(direction === 'encrypt' ? ciphertext.length : mode === 'cbc' ? ciphertext.length : input.length);
        let fn;
        if (contexts[name]) {
          const ctx = contexts[name];
          fn = mode === 'ctr' ? () => ctx.ctr(iv, source, out) : mode === 'cbc' ? () => ctx[direction === 'encrypt' ? 'cbcEncrypt' : 'cbcDecrypt'](iv, source, out) : () => ctx[direction === 'encrypt' ? 'gcmEncrypt' : 'gcmDecrypt'](iv, source, out, aad);
          assert.equal(fn(), expected.length);
        } else {
          const reference = name === 'noble' ? noble : awasm;
          // GCM reference APIs allocate their result; CTR/CBC accept output buffers.
          fn = mode === 'gcm' ? () => reference.gcm(key, iv, aad)[direction](source) : () => reference[mode](key, iv)[direction](source, out);
          const result = fn();
          assert.equal(result.length, expected.length);
          out.set(result);
        }
        assert.deepEqual(out.subarray(0, expected.length), new Uint8Array(expected));
        return { name, fn };
      });
      const measurement = measureRuns(runs, { samples, duration, comparisons }), stats = measurement.comparisons;
      const row = { size, mode, direction, ...measurement };
      results.push(row);
      const summary = Object.entries(stats).map(([name, c]) => `${name} ${c.median.toFixed(2)}x (95% lower ${c.lower95.toFixed(2)}x, ${c.stable ? 'stable' : 'noisy'})`).join('; ');
      console.log(`${String(size).padStart(7)} ${mode} ${direction.padEnd(7)} ${summary}`);
    }
  }
}
const report = { engine: process.version, cpu: cpus()[0]?.model, samples, sampleMilliseconds: duration, keyBits, capacity, simd: !!contexts.wasm?.simd, policy: 'warm public APIs; crypto-4k retains the expanded key; caller outputs where supported (references allocate GCM output); no workers', results };
writeFileSync(resolve(dir, 'benchmark.json'), JSON.stringify(report, null, 2) + '\n');
for (const ctx of Object.values(contexts)) ctx.destroy();
if (process.env.BENCH_GATE === '1' && results.some(r => ['jsVsNoble', 'wasmVsAwasm'].some(k => !r.comparisons[k]?.stable || r.comparisons[k].lower95 <= 1))) process.exitCode = 1;
if (process.env.BENCH_VARIANT_GATE === '1') {
  const accelerated = results.filter(r => r.mode !== 'cbc' && r.size >= 4096);
  assert(accelerated.length, 'The variant gate needs bulk CTR/GCM cases');
  if (accelerated.some(r => !r.comparisons.wasmVsScalar?.stable || r.comparisons.wasmVsScalar.lower95 < 1.2)) process.exitCode = 1;
}
