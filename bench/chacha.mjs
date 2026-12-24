// Serial public-operation benchmarks. Use --browser for a real browser engine.
import assert from 'node:assert/strict';
import { launchBrowser } from '../tools/browser.mjs';
import { createCipheriv, createDecipheriv, createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import lib from '../test/library.js';
import { fixture } from './cases.mjs';
import { runChaCha } from './chacha-cases.mjs';
import { loadChaChaModules, loadSalsaModules } from '../tools/modules.mjs';
import { referenceMetadata } from './references.mjs';
import { xchachaKey } from '../test/chacha-vectors.mjs';
import { salsaOracle, secretboxOracle } from '../test/salsa-vectors.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR, browserMode = process.argv.includes('--browser');
const algorithm = process.env.BENCH_CIPHER || 'chacha';
assert(['chacha', 'xchacha', 'salsa', 'xsalsa'].includes(algorithm), 'BENCH_CIPHER must be chacha, xchacha, salsa or xsalsa');
const extended = algorithm.startsWith('x'), salsa = algorithm.includes('salsa');
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
const allComparisons = [
  { name: 'jsVsNoble', baseline: 'noble', candidate: 'js' },
  { name: 'wasmVsAwasm', baseline: 'awasm', candidate: 'wasm' },
  { name: 'scalarVsAwasm', baseline: 'awasm', candidate: 'scalar' },
  { name: 'wasmVsAwasmClone', baseline: 'awasmClone', candidate: 'wasm' },
  { name: 'scalarVsAwasmClone', baseline: 'awasmClone', candidate: 'scalar' },
  { name: 'wasmVsScalar', baseline: 'scalar', candidate: 'wasm' },
  { name: 'candidateWasmVsWasm', baseline: 'wasm', candidate: 'candidateWasm' },
  { name: 'candidateScalarVsScalar', baseline: 'scalar', candidate: 'candidateScalar' },
  { name: 'wasmVsNative', baseline: 'native', candidate: 'wasm' },
  { name: 'jsVsNative', baseline: 'native', candidate: 'js' },
  { name: 'wasmVsSodium', baseline: 'sodium', candidate: 'wasm' },
  { name: 'jsVsSodium', baseline: 'sodium', candidate: 'js' }
];
const selected = (process.env.BENCH_COMPARE || 'jsVsNoble,wasmVsAwasm').split(',');
assert(selected.length && selected.every(n => allComparisons.some(c => c.name === n)), 'Unknown comparison');
const comparisons = allComparisons.filter(c => selected.includes(c.name));
const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
assert(!browserMode || !names.includes('native'), 'Native OpenSSL timing is Node-only');
assert(!browserMode || !names.includes('sodium'), 'Native libsodium timing is Node-only');
assert(!(extended || salsa) || !names.includes('native'), 'Node has no matching native XChaCha/Salsa API; derived-key or independent-oracle checks are not native timings');
const options = {
  extended, salsa,
  comparisons, samples: Number(process.env.BENCH_SAMPLES || 15), duration: Number(process.env.BENCH_MS || 100),
  reverse: process.env.BENCH_REVERSE === '1',
  warmup: process.env.BENCH_WARMUP_MS === undefined ? undefined : Number(process.env.BENCH_WARMUP_MS),
  sizes: (process.env.BENCH_SIZES || '64,4096,65536,1048576').split(',').map(Number),
  modes: (process.env.BENCH_MODES || (salsa && !extended ? 'xor' : 'xor,aead')).split(','),
  directions: (process.env.BENCH_DIRECTIONS || 'encrypt,decrypt').split(',')
};
assert(!(salsa && !extended && options.modes.includes('aead')), 'Salsa20 has no secretbox mode; use xsalsa');
assert(options.modes.every(m => ['xor', 'aead'].includes(m)) && options.directions.every(d => ['encrypt', 'decrypt'].includes(d)));
options.capacity = Number(process.env.BENCH_CAPACITY || Math.max(...options.sizes));
assert(options.capacity >= Math.max(...options.sizes));
const entries = {};
if (names.includes('noble')) entries.noble = { entry: resolve((salsa ? process.env.NOBLE_SALSA : process.env.NOBLE_CHACHA) || ('references/noble-ciphers/src/' + (salsa ? 'salsa' : 'chacha') + '.ts')) };
if (names.includes('awasm') || names.includes('awasmClone')) {
  assert(process.env.AWASM_NOBLE, 'Set AWASM_NOBLE');
  const targets = { xor: salsa ? 'salsa20' : 'chacha20', aead: salsa ? 'salsa_poly1305' : 'chacha_poly1305' };
  entries.awasm = { entry: resolve(process.env.AWASM_NOBLE),
    backends: Object.fromEntries(options.modes.map(mode => [mode, targets[mode]])) };
}
const references = referenceMetadata(entries), load = salsa ? loadSalsaModules : loadChaChaModules;
const modules = load(dir), vectors = {};
const compareSimdWasmToAwasm = comparisons.some(c => c.candidate === 'wasm' &&
  (c.baseline === 'awasm' || c.baseline === 'awasmClone'));
if (compareSimdWasmToAwasm) {
  if (options.modes.includes('xor'))
    assert.equal(references.awasm.backendSimd?.xor, true, 'awasm-noble stream target must contain SIMD instructions');
  if (options.modes.includes('aead'))
    assert.equal(references.awasm.backendSimd?.aead, true, 'awasm-noble AEAD target must contain SIMD instructions');
}
let candidateModules, moduleHashes;
if (names.includes('candidateWasm') || names.includes('candidateScalar')) {
  assert(process.env.BENCH_CANDIDATE_DIR, 'Set BENCH_CANDIDATE_DIR to a second audited Wasm build');
  candidateModules = load(process.env.BENCH_CANDIDATE_DIR);
  const hashes = bytes => Object.fromEntries(Object.entries(bytes).map(([k, b]) => [k, createHash('sha256').update(b).digest('hex')]));
  moduleHashes = { current: hashes(modules), candidate: hashes(candidateModules) };
}
let sodium;
if (names.includes('sodium')) {
  assert(process.env.SODIUM_LIBRARY, 'Set SODIUM_LIBRARY to the installed native library');
  sodium = createRequire(import.meta.url)(resolve(process.env.SODIUM_ADDON || join(dir, 'sodium.node')));
  references.sodium = { version: sodium.version, sha256: createHash('sha256').update(readFileSync(process.env.SODIUM_LIBRARY)).digest('hex'),
    api: 'native complete calls with reused caller outputs; N-API argument validation included' };
}
for (const size of options.sizes) for (const mode of options.modes) {
  const { key, iv12, iv16, aad, input } = fixture(256, size), iv = Buffer.alloc(16);
  const nonce = extended ? new Uint8Array(24) : salsa ? iv16.subarray(0, 8) : iv12;
  if (extended) { nonce.set(iv16); nonce.set(iv12.subarray(0, 8), 16); }
  if (salsa) { vectors[size + '-' + mode] = mode === 'xor' ? salsaOracle(key, nonce, input) : secretboxOracle(key, nonce, input); continue; }
  const nativeKey = extended ? xchachaKey(key, nonce) : key;
  const nativeNonce = extended ? new Uint8Array(12) : nonce;
  if (extended) nativeNonce.set(nonce.subarray(16), 4);
  iv.set(nativeNonce, 4);
  const cipher = createCipheriv(mode === 'xor' ? 'chacha20' : 'chacha20-poly1305', nativeKey, mode === 'xor' ? iv : nativeNonce,
    mode === 'aead' ? { authTagLength: 16 } : undefined);
  if (mode === 'aead') cipher.setAAD(aad);
  const chunks = [cipher.update(input), cipher.final()]; if (mode === 'aead') chunks.push(cipher.getAuthTag());
  vectors[size + '-' + mode] = new Uint8Array(Buffer.concat(chunks));
}
if (process.env.BENCH_VARIANT_GATE === '1') {
  assert((salsa ? modules.salsaSimd : modules.chachaSimd) && selected.length === 1 && selected[0] === 'wasmVsScalar',
    'Build with SIMD and select only wasmVsScalar; allocating reference calls can disturb the variant gate');
  assert(options.sizes.some(n => n >= 4096), 'The variant gate needs bulk inputs');
}
let results, engine, selectedSimd;
if (!browserMode) {
  const libraries = { lib };
  for (const [name, config] of Object.entries(entries)) libraries[name] = await import(pathToFileURL(config.entry));
  libraries.native = ({ mode, direction, key, iv, aad, source }) => {
    const raw = Buffer.alloc(16); raw.set(iv, 4);
    const cipher = (direction === 'encrypt' ? createCipheriv : createDecipheriv)(mode === 'xor' ? 'chacha20' : 'chacha20-poly1305',
      key, mode === 'xor' ? raw : iv, mode === 'aead' ? { authTagLength: 16 } : undefined);
    if (mode === 'aead') cipher.setAAD(aad);
    if (mode === 'aead' && direction === 'decrypt') { cipher.setAuthTag(source.subarray(-16)); source = source.subarray(0, -16); }
    const chunks = [cipher.update(source), cipher.final()];
    if (mode === 'aead' && direction === 'encrypt') chunks.push(cipher.getAuthTag());
    return Buffer.concat(chunks);
  };
  if (sodium) {
    const id = ['chacha', 'xchacha', 'salsa', 'xsalsa'].indexOf(algorithm);
    libraries.sodium = sodium.run.bind(sodium, id);
  }
  ({ results, selectedSimd } = runChaCha(libraries, modules, candidateModules, vectors, options)); engine = process.version;
  if (compareSimdWasmToAwasm) assert.equal(selectedSimd.wasm, true,
    'awasm comparison requires a cipherlet SIMD build selected during setup');
} else {
  assert(process.env.ESBUILD && process.env.PLAYWRIGHT, 'Set browser/bundler tool paths');
  const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
  const resources = { '/library.js': readFileSync(join(dir, 'cipherlet.js')) };
  for (const [name, config] of Object.entries({ ...entries, helpers: { entry: resolve('bench/chacha-cases.mjs') } })) {
    const result = await esbuild.build({ entryPoints: [config.entry], bundle: true, format: 'iife', globalName: name, tsconfigRaw: {}, write: false });
    resources['/' + name + '.js'] = result.outputFiles[0].text;
  }
  const html = '<!doctype html>' + Object.keys(resources).map(path => '<script src="' + path + '"></script>').join('');
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', resources[req.url] ? 'text/javascript' : 'text/html'); res.end(resources[req.url] || html);
  });
  const tmp = join(dir, 'browser-chacha'); mkdirSync(tmp, { recursive: true });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const browser = await launchBrowser(tmp);
  try {
    const page = await browser.newPage(); page.on('console', message => console.log(message.text()));
    await page.goto('http://127.0.0.1:' + server.address().port);
    const serialize = modules => modules && Object.fromEntries(Object.entries(modules).map(([k, b]) => [k, [...b]]));
    const report = await page.evaluate(({ options, bytes, candidate, vectors }) => {
      const decode = list => list && Object.fromEntries(Object.entries(list).map(([k, b]) => [k, new Uint8Array(b)]));
      for (const key of Object.keys(vectors)) {
        const text = atob(vectors[key]), bytes = new Uint8Array(text.length);
        for (let i = 0; i < bytes.length; i++) bytes[i] = text.charCodeAt(i); vectors[key] = bytes;
      }
      return { engine: navigator.userAgent, ...helpers.runChaCha({ lib: cipherlet,
        noble: globalThis.noble, awasm: globalThis.awasm }, decode(bytes), decode(candidate), vectors, options) };
    }, { options, bytes: serialize(modules), candidate: serialize(candidateModules),
      vectors: Object.fromEntries(Object.entries(vectors).map(([k, b]) => [k, Buffer.from(b).toString('base64')])) });
    ({ results, engine, selectedSimd } = report);
    if (compareSimdWasmToAwasm) assert.equal(selectedSimd.wasm, true,
      'awasm comparison requires a cipherlet SIMD build selected during setup');
  } finally { await browser.close(); server.close(); }
}
writeFileSync(join(dir, algorithm + (browserMode ? '-browser-benchmark.json' : '-benchmark.json')), JSON.stringify({ engine, openssl: names.includes('native') ? process.versions.openssl : undefined, options, references, selectedSimd, moduleHashes,
  policy: 'warm public APIs; cipherlet retains its key; awasm clone retains key/nonce/AAD but allocates stream scratch; noble, awasm and libsodium reuse caller outputs; OpenSSL allocates; no workers', results }, null, 2) + '\n');
if (process.env.BENCH_GATE === '1' && results.some(row => Object.values(row.comparisons).some(c => !c.stable || c.lower95 <= 1))) process.exitCode = 1;
if (process.env.BENCH_VARIANT_GATE === '1' && (!selectedSimd.wasm || results.filter(row => row.size >= 4096)
  .some(row => !row.comparisons.wasmVsScalar.stable || row.comparisons.wasmVsScalar.lower95 < 1.2))) process.exitCode = 1;
