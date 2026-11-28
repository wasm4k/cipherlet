// Real-browser counterpart to the Node benchmark; generated files stay in scratch.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { createCipheriv } from 'node:crypto';
import { loadModules } from '../tools/modules.mjs';
import { selectComparisons } from './measure.mjs';
const dir = process.env.CRYPTO4K_BUILD_DIR;
const keyBits = Number(process.env.BENCH_KEY_BITS || 256);
const comparisons = selectComparisons(process.env.BENCH_COMPARE?.split(','));
const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
const sizes = (process.env.BENCH_SIZES || '16,1024,16384,65536,1048576').split(',').map(Number);
const modes = (process.env.BENCH_MODES || 'ctr,cbc,gcm').split(',');
assert([128, 192, 256].includes(keyBits), 'BENCH_KEY_BITS must be 128, 192, or 256');
assert(dir && process.env.ESBUILD && process.env.PLAYWRIGHT && process.env.CHROMIUM,
  'Set build, bundler and browser environment variables as documented');
if (names.includes('awasm')) assert(process.env.AWASM_NOBLE, 'Set AWASM_NOBLE to the compiled wasm.js entry');
const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
const { chromium } = await import(pathToFileURL(resolve(process.env.PLAYWRIGHT)));
const tmp = join(dir, 'browser'); mkdirSync(tmp, { recursive: true }); process.env.TMPDIR = tmp;
const resources = { '/crypto4k.js': readFileSync(join(dir, 'crypto4k.js')) };
const measurementBundle = await esbuild.build({ entryPoints: ['bench/measure.mjs'], bundle: true, format: 'iife', globalName: 'crypto4kBench', target: 'es2022', write: false });
resources['/measure.js'] = measurementBundle.outputFiles[0].text;
for (const [name, entry] of [['noble', process.env.NOBLE_CIPHERS || 'references/noble-ciphers/src/aes.ts'], ['awasm', process.env.AWASM_NOBLE]]) {
  if (!names.includes(name)) continue;
  const bundle = await esbuild.build({ stdin: { contents: 'export {ctr,cbc,gcm} from ' + JSON.stringify(resolve(entry)), resolveDir: process.cwd() }, bundle: true, format: 'iife', globalName: name, target: 'es2022', tsconfigRaw: {}, write: false });
  resources['/' + name + '.js'] = bundle.outputFiles[0].text;
  writeFileSync(join(dir, 'reference-' + name + '.js'), bundle.outputFiles[0].text);
}
const vectors = {};
for (const size of sizes) for (const mode of modes) {
  const cipher = createCipheriv('aes-' + keyBits + '-' + mode, new Uint8Array(keyBits / 8).fill(37), new Uint8Array(mode === 'gcm' ? 12 : 16).fill(81));
  if (mode === 'gcm') cipher.setAAD(new Uint8Array(32).fill(7));
  const chunks = [cipher.update(new Uint8Array(size).fill(0x63)), cipher.final()];
  if (mode === 'gcm') chunks.push(cipher.getAuthTag());
  vectors[mode + size] = [...Buffer.concat(chunks)];
}
const modules = Object.fromEntries(Object.entries(loadModules(dir)).map(([key, bytes]) => [key, [...bytes]]));
const html = '<!doctype html>' + Object.keys(resources).map(path => '<script src="' + path + '"></script>').join('');
const server = createServer((req, res) => {
  res.setHeader('Content-Type', resources[req.url] ? 'text/javascript' : 'text/html');
  res.end(resources[req.url] || html);
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, headless: true,
  env: { ...process.env, TMPDIR: tmp, XDG_CONFIG_HOME: tmp, XDG_CACHE_HOME: tmp, XDG_RUNTIME_DIR: tmp } });
try {
  const page = await browser.newPage();
  page.on('console', message => console.log(message.text()));
  await page.goto('http://127.0.0.1:' + server.address().port);
  const report = await page.evaluate(({ binaries, duration, samples, sizes, modes, directions, comparisons, names, vectors, keyBits, capacity }) => {
    capacity = capacity || Math.max(...sizes);
    if (capacity < Math.max(...sizes)) throw new Error('BENCH_CAPACITY must cover every input');
    const modules = Object.fromEntries(Object.entries(binaries).map(([k, v]) => [k, new Uint8Array(v)]));
    const scalarModules = { ...modules }; delete scalarModules.ctrSimd;
    const key = new Uint8Array(keyBits / 8).fill(37), iv16 = new Uint8Array(16).fill(81), iv12 = iv16.subarray(0, 12), aad = new Uint8Array(32).fill(7);
    const contexts = Object.fromEntries(names.filter(name => ['js', 'scalar', 'wasm'].includes(name)).map(name => [name, crypto4k.createAES(key, {
      backend: name === 'js' ? 'js' : 'wasm', modules: name === 'scalar' ? scalarModules : modules, capacity
    })]));
    const rows = [];
    for (const size of sizes) {
      const input = new Uint8Array(size).fill(0x63);
      for (const mode of modes) {
        const iv = mode === 'gcm' ? iv12 : iv16;
        const ciphertext = new Uint8Array(vectors[mode + size]);
        for (const direction of directions) {
          const source = direction === 'encrypt' ? input : ciphertext, expected = direction === 'encrypt' ? ciphertext : input;
          const runs = names.map(name => {
            const out = new Uint8Array(direction === 'encrypt' ? ciphertext.length : mode === 'cbc' ? ciphertext.length : input.length);
            let fn, result;
            if (contexts[name]) {
              const ctx = contexts[name];
              fn = mode === 'ctr' ? () => ctx.ctr(iv, source, out) : mode === 'cbc' ? () => ctx[direction === 'encrypt' ? 'cbcEncrypt' : 'cbcDecrypt'](iv, source, out) : () => ctx[direction === 'encrypt' ? 'gcmEncrypt' : 'gcmDecrypt'](iv, source, out, aad);
              result = out.subarray(0, fn());
            } else {
              const reference = name === 'noble' ? noble : awasm;
              fn = mode === 'gcm' ? () => reference.gcm(key, iv, aad)[direction](source) : () => reference[mode](key, iv)[direction](source, out);
              result = fn();
            }
            if (result.length !== expected.length || !result.every((x, i) => x === expected[i])) throw new Error('benchmark mismatch');
            return { name, fn };
          });
          const measurement = crypto4kBench.measureRuns(runs, { samples, duration, comparisons }), stats = measurement.comparisons;
          const row = { size, mode, direction, ...measurement };
          const summary = Object.entries(stats).map(([name, c]) => `${name} ${c.median.toFixed(2)}x (95% lower ${c.lower95.toFixed(2)}x, ${c.stable ? 'stable' : 'noisy'})`).join('; ');
          rows.push(row); console.log(`${size} ${mode} ${direction}: ${summary}`);
        }
      }
    }
    for (const ctx of Object.values(contexts)) ctx.destroy();
    return { engine: navigator.userAgent, samples, sampleMilliseconds: duration, keyBits, capacity, simd: !!contexts.wasm?.simd,
      policy: 'warm public APIs; crypto-4k retains expanded keys; reference GCM allocates output; all other outputs reused', results: rows };
  }, { binaries: modules, keyBits, capacity: Number(process.env.BENCH_CAPACITY || 0), duration: Number(process.env.BENCH_MS || 100), samples: Number(process.env.BENCH_SAMPLES || 15), sizes, modes, directions: (process.env.BENCH_DIRECTIONS || 'encrypt,decrypt').split(','), comparisons, names, vectors });
  writeFileSync(resolve(dir, 'browser-benchmark.json'), JSON.stringify(report, null, 2) + '\n');
  if (process.env.BENCH_GATE === '1' && report.results.some(r => ['jsVsNoble', 'wasmVsAwasm'].some(k => !r.comparisons[k]?.stable || r.comparisons[k].lower95 <= 1))) process.exitCode = 1;
  if (process.env.BENCH_VARIANT_GATE === '1') {
    assert(report.simd, 'Build with --features=simd128 for the variant gate');
    const accelerated = report.results.filter(r => r.mode !== 'cbc' && r.size >= 4096);
    assert(accelerated.length, 'The variant gate needs bulk CTR/GCM cases');
    if (accelerated.some(r => !r.comparisons.wasmVsScalar?.stable || r.comparisons.wasmVsScalar.lower95 < 1.2)) process.exitCode = 1;
  }
} finally { await browser.close(); server.close(); }
