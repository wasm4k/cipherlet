// Real-browser counterpart to the Node benchmark; generated files stay in scratch.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { createCipheriv } from 'node:crypto';
import { loadModules } from '../tools/modules.mjs';
import { selectComparisons } from './measure.mjs';
import { fixture, supports } from './cases.mjs';
import { referenceEntries, referenceMetadata } from './references.mjs';
const dir = process.env.CRYPTO4K_BUILD_DIR;
const keyBits = Number(process.env.BENCH_KEY_BITS || 256);
const comparisons = selectComparisons(process.env.BENCH_COMPARE?.split(','));
const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
assert(!names.includes('native'), 'Native OpenSSL timing is Node-only');
const sizes = (process.env.BENCH_SIZES || '16,1024,16384,65536,1048576').split(',').map(Number);
const modes = (process.env.BENCH_MODES || 'ctr,cbc,gcm').split(',');
assert([128, 192, 256].includes(keyBits), 'BENCH_KEY_BITS must be 128, 192, or 256');
assert(dir && process.env.ESBUILD && process.env.PLAYWRIGHT && process.env.CHROMIUM,
  'Set build, bundler and browser environment variables as documented');
const entries = referenceEntries(names), references = referenceMetadata(entries);
const pattern = process.env.BENCH_PATTERN || 'random';
const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
const { chromium } = await import(pathToFileURL(resolve(process.env.PLAYWRIGHT)));
const tmp = join(dir, 'browser'); mkdirSync(tmp, { recursive: true }); process.env.TMPDIR = tmp;
const resources = { '/crypto4k.js': readFileSync(join(dir, 'crypto4k.js')) };
const measurementBundle = await esbuild.build({ entryPoints: ['bench/measure.mjs'], bundle: true, format: 'iife', globalName: 'crypto4kBench', target: 'es2022', write: false });
resources['/measure.js'] = measurementBundle.outputFiles[0].text;
const casesBundle = await esbuild.build({ entryPoints: ['bench/cases.mjs'], bundle: true, format: 'iife', globalName: 'crypto4kCases', target: 'es2022', write: false });
resources['/cases.js'] = casesBundle.outputFiles[0].text;
const grouped = {};
for (const [name, config] of Object.entries(entries))
  (grouped[config.library || name] ||= []).push('export {' + config.exports.join(',') + '} from ' + JSON.stringify(config.entry) + ';');
for (const [name, sources] of Object.entries(grouped)) {
  if (name === 'asmcrypto') {
    // esbuild strips "use asm" and changes this reference's optimization path.
    // Load the published self-contained ES5 module without transforming it.
    const source = readFileSync(entries.asmcrypto.entry, 'utf8');
    assert(source.includes('"use asm"') || source.includes("'use asm'"), 'ASMCRYPTO must preserve its asm.js directive');
    resources['/asmcrypto.js'] = source + '\nglobalThis.asmcrypto = { AES_CTR, AES_CBC, AES_GCM };\n';
    writeFileSync(join(dir, 'reference-asmcrypto.js'), resources['/asmcrypto.js']);
    continue;
  }
  const bundle = await esbuild.build({ stdin: { contents: sources.join('\n'), resolveDir: process.cwd() }, bundle: true, format: 'iife', globalName: name, target: 'es2022', tsconfigRaw: {}, write: false });
  resources['/' + name + '.js'] = bundle.outputFiles[0].text;
  writeFileSync(join(dir, 'reference-' + name + '.js'), bundle.outputFiles[0].text);
}
const vectors = {};
for (const size of sizes) for (const mode of modes) {
  if (!comparisons.some(c => supports(c.baseline, mode) && supports(c.candidate, mode))) continue;
  const { key, iv16, iv12, aad, input } = fixture(keyBits, size, pattern);
  const cipher = createCipheriv('aes-' + keyBits + '-' + mode, key, mode === 'gcm' ? iv12 : iv16);
  if (mode === 'gcm') cipher.setAAD(aad);
  const chunks = [cipher.update(input), cipher.final()];
  if (mode === 'gcm') chunks.push(cipher.getAuthTag());
  vectors[mode + size] = [...Buffer.concat(chunks)];
}
const modules = Object.fromEntries(Object.entries(loadModules(dir)).map(([key, bytes]) => [key, [...bytes]]));
const html = '<!doctype html>' + Object.keys(resources).map(path => '<script' + (path === '/asmcrypto.js' ? ' type="module"' : '') + ' src="' + path + '"></script>').join('');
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
  const report = await page.evaluate(({ binaries, duration, samples, sizes, modes, directions, comparisons, names, vectors, keyBits, capacity, pattern, references, libraryNames }) => {
    capacity = capacity || Math.max(...sizes);
    if (capacity < Math.max(...sizes)) throw new Error('BENCH_CAPACITY must cover every input');
    const modules = Object.fromEntries(Object.entries(binaries).map(([k, v]) => [k, new Uint8Array(v)]));
    const scalarModules = { ...modules }; delete scalarModules.ctrSimd; delete scalarModules.inverseSimd; delete scalarModules.forwardSimd;
    const { fixture, supports, makeRun, verifyRun } = crypto4kCases;
    const { key, iv16, iv12, aad } = fixture(keyBits, 0, pattern);
    const libraries = Object.fromEntries(libraryNames.map(name => [name, globalThis[name]]));
    const contexts = Object.fromEntries(names.filter(name => ['js', 'scalar', 'wasm'].includes(name)).map(name => [name, crypto4k.createAES(key, {
      backend: name === 'js' ? 'js' : 'wasm', modules: name === 'scalar' ? scalarModules : modules, capacity
    })]));
    const rows = [];
    for (const size of sizes) {
      const { input } = fixture(keyBits, size, pattern);
      for (const mode of modes) {
        const active = comparisons.filter(c => supports(c.baseline, mode) && supports(c.candidate, mode));
        if (!active.length) continue;
        const activeNames = [...new Set(active.flatMap(c => [c.baseline, c.candidate]))];
        const iv = mode === 'gcm' ? iv12 : iv16;
        const ciphertext = new Uint8Array(vectors[mode + size]);
        for (const direction of directions) {
          const source = direction === 'encrypt' ? input : ciphertext, expected = direction === 'encrypt' ? ciphertext : input;
          const runs = activeNames.map(name => makeRun(name, contexts, libraries, { mode, direction, key, iv, aad, source, expected }));
          for (const run of runs) verifyRun(run, expected);
          const measurement = crypto4kBench.measureRuns(runs, { samples, duration, comparisons: active }), stats = measurement.comparisons;
          for (const run of runs) { verifyRun(run, expected); run.dispose?.(); }
          const row = { size, mode, direction, ...measurement };
          const summary = Object.entries(stats).map(([name, c]) => `${name} ${c.median.toFixed(2)}x (95% lower ${c.lower95.toFixed(2)}x, ${c.stable ? 'stable' : 'noisy'})`).join('; ');
          rows.push(row); console.log(`${size} ${mode} ${direction}: ${summary}`);
        }
      }
    }
    for (const ctx of Object.values(contexts)) ctx.destroy();
    return { engine: navigator.userAgent, samples, sampleMilliseconds: duration, keyBits, capacity, pattern, references, simd: !!contexts.wasm?.simd,
      policy: 'warm public APIs; crypto-4k and StableLib retain keys; awasm clone retains key/IV/AAD; caller outputs where supported; complete streaming calls; no workers', results: rows };
  }, { binaries: modules, keyBits, capacity: Number(process.env.BENCH_CAPACITY || 0), duration: Number(process.env.BENCH_MS || 100), samples: Number(process.env.BENCH_SAMPLES || 15), sizes, modes, directions: (process.env.BENCH_DIRECTIONS || 'encrypt,decrypt').split(','), comparisons, names, vectors, pattern, references, libraryNames: Object.keys(grouped) });
  assert(report.results.length, 'No supported benchmark cases selected');
  writeFileSync(resolve(dir, 'browser-benchmark.json'), JSON.stringify(report, null, 2) + '\n');
  if (process.env.BENCH_GATE === '1' && report.results.some(r => Object.values(r.comparisons).some(c => !c.stable || c.lower95 <= 1))) process.exitCode = 1;
  if (process.env.BENCH_VARIANT_GATE === '1') {
    assert(report.simd, 'Build with --features=simd128 for the variant gate');
    const accelerated = report.results.filter(r => r.size >= 4096 && (r.mode !== 'cbc' || (modules.inverseSimd && r.direction === 'decrypt')));
    assert(accelerated.length, 'The variant gate needs bulk CTR/GCM or accelerated CBC decryption cases');
    if (accelerated.some(r => !r.comparisons.wasmVsScalar?.stable || r.comparisons.wasmVsScalar.lower95 < 1.2)) process.exitCode = 1;
  }
} finally { await browser.close(); server.close(); }
