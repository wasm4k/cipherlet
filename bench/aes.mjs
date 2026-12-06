// Warm public-API throughput. Prepared keys are retained by cipherlet; reference
// APIs perform their own documented per-message setup. Binary loading is untimed.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createCipheriv, createDecipheriv } from 'node:crypto';
import { cpus } from 'node:os';
import lib from '../test/library.js';
import { loadModules } from '../tools/modules.mjs';
import { measureRuns, selectComparisons } from './measure.mjs';
import { fixture, supports, makeRun, verifyRun } from './cases.mjs';
import { referenceEntries, referenceMetadata, loadReferences } from './references.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
const comparisons = selectComparisons(process.env.BENCH_COMPARE?.split(','));
const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
const entries = referenceEntries(names), references = referenceMetadata(entries), libraries = await loadReferences(entries);
libraries.native = ({ mode, direction, key, iv, aad, source }) => {
  const decrypt = direction === 'decrypt';
  const cipher = (decrypt ? createDecipheriv : createCipheriv)('aes-' + key.length * 8 + '-' + mode, key, iv);
  if (mode === 'gcm') {
    cipher.setAAD(aad);
    if (decrypt) { cipher.setAuthTag(source.subarray(-16)); source = source.subarray(0, -16); }
  }
  const parts = [cipher.update(source), cipher.final()];
  if (mode === 'gcm' && !decrypt) parts.push(cipher.getAuthTag());
  return Buffer.concat(parts);
};
const modules = loadModules(dir), scalarModules = { ...modules };
delete scalarModules.ctrSimd; delete scalarModules.inverseSimd; delete scalarModules.forwardSimd;
const samples = Number(process.env.BENCH_SAMPLES || 15), duration = Number(process.env.BENCH_MS || 100);
const warmup = process.env.BENCH_WARMUP_MS === undefined ? undefined : Number(process.env.BENCH_WARMUP_MS);
const sizes = (process.env.BENCH_SIZES || '16,1024,16384,65536,1048576').split(',').map(Number);
const capacity = Number(process.env.BENCH_CAPACITY || Math.max(...sizes));
assert(capacity >= Math.max(...sizes), 'BENCH_CAPACITY must cover every input');
const keyBits = Number(process.env.BENCH_KEY_BITS || 256);
assert([128, 192, 256].includes(keyBits), 'BENCH_KEY_BITS must be 128, 192, or 256');
const pattern = process.env.BENCH_PATTERN || 'random';
const { key, iv16, iv12, aad } = fixture(keyBits, 0, pattern);
const contexts = Object.fromEntries(names.filter(name => ['js', 'scalar', 'wasm'].includes(name)).map(name => [name, lib.createAES(key, {
  backend: name === 'js' ? 'js' : 'wasm', modules: name === 'scalar' ? scalarModules : modules, capacity
})]));
if (process.env.BENCH_VARIANT_GATE === '1') assert(contexts.wasm?.simd, 'Build with --features=simd128 and select wasmVsScalar for the variant gate');
const results = [];
for (const size of sizes) {
  const { input } = fixture(keyBits, size, pattern);
  for (const mode of (process.env.BENCH_MODES || 'ctr,cbc,gcm').split(',')) {
    const active = comparisons.filter(c => supports(c.baseline, mode) && supports(c.candidate, mode));
    if (!active.length) continue;
    const activeNames = [...new Set(active.flatMap(c => [c.baseline, c.candidate]))];
    const iv = mode === 'gcm' ? iv12 : iv16;
    const cipher = createCipheriv('aes-' + keyBits + '-' + mode, key, iv);
    if (mode === 'gcm') cipher.setAAD(aad);
    const chunks = [cipher.update(input), cipher.final()];
    if (mode === 'gcm') chunks.push(cipher.getAuthTag());
    // Normalize Buffer/Uint8Array across runtimes and encryption/decryption.
    const ciphertext = new Uint8Array(Buffer.concat(chunks));
    for (const direction of (process.env.BENCH_DIRECTIONS || 'encrypt,decrypt').split(',')) {
      const source = direction === 'encrypt' ? input : ciphertext;
      const expected = direction === 'encrypt' ? ciphertext : input;
      const runs = activeNames.map(name => makeRun(name, contexts, libraries, { mode, direction, key, iv, aad, source, expected }));
      for (const run of runs) verifyRun(run, expected);
      const measurement = measureRuns(runs, { samples, duration, warmup, comparisons: active }), stats = measurement.comparisons;
      for (const run of runs) { verifyRun(run, expected); run.dispose?.(); }
      const row = { size, mode, direction, ...measurement };
      results.push(row);
      const summary = Object.entries(stats).map(([name, c]) => `${name} ${c.median.toFixed(2)}x (95% lower ${c.lower95.toFixed(2)}x, ${c.stable ? 'stable' : 'noisy'})`).join('; ');
      console.log(`${String(size).padStart(7)} ${mode} ${direction.padEnd(7)} ${summary}`);
    }
  }
}
assert(results.length, 'No supported benchmark cases selected');
const report = { engine: process.version, openssl: names.includes('native') ? process.versions.openssl : undefined, cpu: cpus()[0]?.model, samples, sampleMilliseconds: duration, warmupMilliseconds: warmup ?? Math.max(250, duration * 3), keyBits, capacity, pattern, simd: !!contexts.wasm?.simd,
  references, policy: 'warm public APIs; cipherlet and StableLib retain keys; awasm clone retains key/IV/AAD; native includes setup and output allocation; caller outputs where supported; complete streaming calls; no workers', results };
writeFileSync(resolve(dir, 'benchmark.json'), JSON.stringify(report, null, 2) + '\n');
for (const ctx of Object.values(contexts)) ctx.destroy();
if (process.env.BENCH_GATE === '1' && results.some(r => Object.values(r.comparisons).some(c => !c.stable || c.lower95 <= 1))) process.exitCode = 1;
if (process.env.BENCH_VARIANT_GATE === '1') {
  const accelerated = results.filter(r => r.size >= 4096 && (r.mode !== 'cbc' || (modules.inverseSimd && r.direction === 'decrypt')));
  assert(accelerated.length, 'The variant gate needs bulk CTR/GCM or accelerated CBC decryption cases');
  if (accelerated.some(r => !r.comparisons.wasmVsScalar?.stable || r.comparisons.wasmVsScalar.lower95 < 1.2)) process.exitCode = 1;
}
