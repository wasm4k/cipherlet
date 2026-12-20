// Warm public-API throughput. Prepared keys are retained by cipherlet; reference
// APIs perform their own documented per-message setup. Binary loading is untimed.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createCipheriv, createDecipheriv } from 'node:crypto';
import { cpus } from 'node:os';
import lib from '../test/library.js';
import { loadAESModeModules, loadModules } from '../tools/modules.mjs';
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
const modules = loadModules(dir), modeModules = loadAESModeModules(dir), scalarModules = { ...modules };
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
const benchmarkModes = (process.env.BENCH_MODES || 'ctr,cbc,gcm').split(',');
const contextSets = new Map();
function contextsFor(mode) {
  if (!contextSets.has(mode)) {
    const contexts = Object.fromEntries(names.filter(name => ['js', 'scalar', 'wasm'].includes(name)).map(name => [name, lib.createAES(key, {
      backend: name === 'js' ? 'js' : 'wasm', modules: name === 'scalar' ? scalarModules : modules,
      capacity, gcm: mode === 'gcm'
    })]));
    contextSets.set(mode, contexts);
  }
  return contextSets.get(mode);
}
function createMergedScalar(mode, direction) {
  var kernel;
  if (mode === 'ctr') kernel = modeModules.aesCtr;
  else if (mode === 'gcm') kernel = modeModules.aesGcm;
  else if (mode === 'cbc') kernel = direction === 'encrypt' ? modules.aes : modeModules.aesInverse;
  else throw new Error('No standalone scalar kernel for ' + mode);
  var options = { modules: { kernel: kernel }, capacity: capacity };
  return direction === 'encrypt' ? lib.createAESCipher(mode, key, options) :
    lib.createAESDecipher(mode, key, options);
}
function comparesWasmWithAwasm(comparison) {
  return comparison.candidate === 'wasm' &&
    (comparison.baseline === 'awasm' || comparison.baseline === 'awasmStream' || comparison.baseline === 'awasmClone');
}
function simdModuleFor(mode, direction) {
  if (mode === 'cbc') return direction === 'decrypt' ? modules.inverseSimd : null;
  return mode === 'ctr' || mode === 'gcm' ? modules.ctrSimd : null;
}
function selectedCipherletSimd(mode, direction) {
  var bytes = simdModuleFor(mode, direction);
  // This mirrors wasm-instances.js optional-module selection. The general AES
  // context has one aggregate `simd` flag, so it cannot identify a mode target.
  return !!bytes && typeof WebAssembly.validate === 'function' && WebAssembly.validate(bytes);
}
function cipherletTarget(mode, direction, simd) {
  if (!simd) return 'scalar';
  if (mode === 'gcm') return 'SIMD CTR + SIMD GHASH';
  if (mode === 'cbc') return 'SIMD inverse AES';
  return 'SIMD CTR';
}
const results = [];
for (const size of sizes) {
  const { input } = fixture(keyBits, size, pattern);
  for (const mode of benchmarkModes) {
    const active = comparisons.filter(c => supports(c.baseline, mode) && supports(c.candidate, mode));
    if (!active.length) continue;
    const activeNames = [...new Set(active.flatMap(c => [c.baseline, c.candidate]))];
    const contexts = contextsFor(mode);
    const iv = mode === 'gcm' ? iv12 : iv16;
    const cipher = createCipheriv('aes-' + keyBits + '-' + mode, key, iv);
    if (mode === 'gcm') cipher.setAAD(aad);
    const chunks = [cipher.update(input), cipher.final()];
    if (mode === 'gcm') chunks.push(cipher.getAuthTag());
    // Normalize Buffer/Uint8Array across runtimes and encryption/decryption.
    const ciphertext = new Uint8Array(Buffer.concat(chunks));
    for (const direction of (process.env.BENCH_DIRECTIONS || 'encrypt,decrypt').split(',')) {
      const comparesAwasm = active.some(comparesWasmWithAwasm);
      const simdModule = simdModuleFor(mode, direction);
      const cipherletSimd = activeNames.includes('wasm') && selectedCipherletSimd(mode, direction);
      if (comparesAwasm) {
        assert(references.awasm?.backendSimd?.[mode] !== undefined,
          `awasm comparison has no inspected ${mode} target`);
        if (mode === 'gcm') assert.equal(references.awasm.backendSimd[mode], true,
          'awasm-noble AES-GCM comparison must use its SIMD target');
        if (simdModule) assert(cipherletSimd,
          `awasm comparison requires the cipherlet SIMD target for ${mode} ${direction}`);
      }
      if (process.env.BENCH_VARIANT_GATE === '1' && activeNames.includes('wasm')) {
        assert(cipherletSimd || !simdModuleFor(mode, direction),
          `SIMD variant target was not selected for ${mode} ${direction}`);
      }
      const source = direction === 'encrypt' ? input : ciphertext;
      const expected = direction === 'encrypt' ? ciphertext : input;
      const mergedContext = activeNames.includes('mergedScalar') ? createMergedScalar(mode, direction) : null;
      const operationContexts = mergedContext ? { ...contexts, mergedScalar: mergedContext } : contexts;
      const runs = activeNames.map(name => makeRun(name, operationContexts, libraries, { mode, direction, key, iv, aad, source, expected }));
      for (const run of runs) verifyRun(run, expected);
      const measurement = measureRuns(runs, { samples, duration, warmup, comparisons: active }), stats = measurement.comparisons;
      for (const run of runs) { verifyRun(run, expected); run.dispose?.(); }
      if (mergedContext) mergedContext.destroy();
      var mergedKernel;
      if (activeNames.includes('mergedScalar')) {
        if (mode === 'ctr') mergedKernel = 'aes-ctr';
        else if (mode === 'gcm') mergedKernel = 'aes-gcm';
        else mergedKernel = direction === 'encrypt' ? 'aes' : 'aes-inverse';
      }
      const row = { size, mode, direction,
        cipherletKernel: mergedKernel,
        backendTargets: { cipherletSimd, cipherletTarget: cipherletTarget(mode, direction, cipherletSimd),
          mergedScalar: activeNames.includes('mergedScalar'),
          awasmSimd: references.awasm?.backendSimd?.[mode],
          awasmTarget: references.awasm?.backendSimd?.[mode] === undefined ? undefined :
            references.awasm.backendSimd[mode] ? 'SIMD' : 'scalar' }, ...measurement };
      results.push(row);
      const target = references.awasm?.backendSimd?.[mode] === undefined ? '' :
        ` [cipherlet ${row.backendTargets.mergedScalar && !activeNames.includes('wasm') ? 'merged scalar' : row.backendTargets.cipherletTarget}, awasm ${row.backendTargets.awasmTarget}]`;
      const summary = Object.entries(stats).map(([name, c]) => `${name} ${c.median.toFixed(2)}x (95% lower ${c.lower95.toFixed(2)}x, ${c.stable ? 'stable' : 'noisy'})`).join('; ');
      console.log(`${String(size).padStart(7)} ${mode} ${direction.padEnd(7)}${target} ${summary}`);
    }
  }
}
assert(results.length, 'No supported benchmark cases selected');
const report = { engine: process.version, openssl: names.includes('native') ? process.versions.openssl : undefined, cpu: cpus()[0]?.model, samples, sampleMilliseconds: duration, warmupMilliseconds: warmup ?? Math.max(250, duration * 3), keyBits, capacity, pattern, simd: results.some(r => r.backendTargets.cipherletSimd),
  references, policy: 'warm public APIs; cipherlet, mergedScalar and StableLib retain keys; awasm clone retains key/IV/AAD; native includes setup and output allocation; caller outputs where supported; complete streaming calls; no workers', results };
writeFileSync(resolve(dir, 'benchmark.json'), JSON.stringify(report, null, 2) + '\n');
for (const contexts of contextSets.values()) for (const ctx of Object.values(contexts)) ctx.destroy();
if (process.env.BENCH_GATE === '1' && results.some(r => Object.values(r.comparisons).some(c => !c.stable || c.lower95 <= 1))) process.exitCode = 1;
if (process.env.BENCH_VARIANT_GATE === '1') {
  const accelerated = results.filter(r => r.size >= 4096 && r.backendTargets.cipherletSimd);
  assert(accelerated.length, 'The variant gate needs bulk cases with a selected SIMD target');
  if (accelerated.some(r => !r.comparisons.wasmVsScalar?.stable || r.comparisons.wasmVsScalar.lower95 < 1.2)) process.exitCode = 1;
}
