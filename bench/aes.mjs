// Warm public-API throughput. Prepared keys are retained by crypto-4k; reference
// APIs perform their own documented per-message setup. Binary loading is untimed.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createCipheriv } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { cpus } from 'node:os';
import lib from '../src/index.js';

const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir && process.env.AWASM_NOBLE, 'Set CRYPTO4K_BUILD_DIR and AWASM_NOBLE (compiled wasm.js entry)');
const noble = await import(pathToFileURL(resolve(process.env.NOBLE_CIPHERS || 'references/noble-ciphers/src/aes.ts')));
const awasm = await import(pathToFileURL(resolve(process.env.AWASM_NOBLE)));
const modules = Object.fromEntries(['aes', 'inverse', 'ctr', 'ghash'].map(n => [n, new Uint8Array(readFileSync(resolve(dir, n + '.wasm')))]));
const samples = Number(process.env.BENCH_SAMPLES || 5), duration = Number(process.env.BENCH_MS || 25);
const sizes = (process.env.BENCH_SIZES || '16,1024,16384,65536,1048576').split(',').map(Number);
const keyBits = Number(process.env.BENCH_KEY_BITS || 256);
assert([128, 192, 256].includes(keyBits), 'BENCH_KEY_BITS must be 128, 192, or 256');
const key = new Uint8Array(keyBits / 8).fill(37), iv16 = new Uint8Array(16).fill(81), iv12 = iv16.subarray(0, 12), aad = new Uint8Array(32).fill(7);
const contexts = Object.fromEntries(['js', 'wasm'].map(backend => [backend, lib.createAES(key, { backend, modules, capacity: Math.max(...sizes) })]));
function measure(fn) {
  let count = 0, elapsed = 0, start = performance.now();
  do { for (let i = 0; i < 8; i++) fn(); count += 8; elapsed = performance.now() - start; } while (elapsed < duration);
  return elapsed * 1e6 / count;
}
const median = a => a.slice().sort((a, b) => a - b)[Math.floor(a.length / 2)];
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
    for (const direction of ['encrypt', 'decrypt']) {
      const source = direction === 'encrypt' ? input : ciphertext;
      const expected = direction === 'encrypt' ? ciphertext : input;
      const runs = ['js', 'wasm', 'noble', 'awasm'].map(name => {
        const out = new Uint8Array(direction === 'encrypt' ? ciphertext.length : mode === 'cbc' ? ciphertext.length : input.length);
        let fn;
        if (name === 'js' || name === 'wasm') {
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
        measure(fn);
        return { name, fn, ns: [] };
      });
      for (let sample = 0; sample < samples; sample++) {
        for (let i = 0; i < runs.length; i++) {
          const run = runs[(i + sample) % runs.length]; run.ns.push(measure(run.fn));
        }
      }
      const timings = Object.fromEntries(runs.map(r => [r.name, median(r.ns)]));
      const row = { size, mode, direction, ns: timings, jsVsNoble: timings.noble / timings.js, wasmVsAwasm: timings.awasm / timings.wasm };
      results.push(row);
      console.log(`${String(size).padStart(7)} ${mode} ${direction.padEnd(7)} JS/noble ${row.jsVsNoble.toFixed(2)}x; Wasm/awasm ${row.wasmVsAwasm.toFixed(2)}x`);
    }
  }
}
const report = { engine: process.version, cpu: cpus()[0]?.model, samples, sampleMilliseconds: duration, keyBits, policy: 'warm public APIs; crypto-4k retains the expanded key; caller outputs where supported (references allocate GCM output); no workers', results };
writeFileSync(resolve(dir, 'benchmark.json'), JSON.stringify(report, null, 2) + '\n');
for (const ctx of Object.values(contexts)) ctx.destroy();
if (process.env.BENCH_GATE === '1' && results.some(r => r.jsVsNoble <= 1 || r.wasmVsAwasm <= 1)) process.exitCode = 1;
