// Real-browser counterpart to the Node benchmark; generated files stay in scratch.
import assert from 'node:assert/strict';
import { launchBrowser } from '../tools/browser.mjs';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { createCipheriv } from 'node:crypto';
import { loadAESModeModules, loadModules } from '../tools/modules.mjs';
import { selectComparisons } from './measure.mjs';
import { fixture, passesAesVariantGate, supports } from './cases.mjs';
import { referenceEntries, referenceMetadata } from './references.mjs';
const dir = process.env.CRYPTO4K_BUILD_DIR;
const duration = Number(process.env.BENCH_MS || 100);
const warmup = process.env.BENCH_WARMUP_MS === undefined ? Math.max(250, duration * 3) : Number(process.env.BENCH_WARMUP_MS);
const reverse = process.env.BENCH_REVERSE === '1';
const keyBits = Number(process.env.BENCH_KEY_BITS || 256);
const comparisons = selectComparisons(process.env.BENCH_COMPARE?.split(','));
const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
const native = names.includes('native');
const sizes = (process.env.BENCH_SIZES || '16,1024,16384,65536,1048576').split(',').map(Number);
const modes = (process.env.BENCH_MODES || (native ? 'gcm' : 'ctr,cbc,gcm')).split(',');
const directions = (process.env.BENCH_DIRECTIONS || (native ? 'encrypt' : 'encrypt,decrypt')).split(',');
if (native) {
  assert(comparisons.length === 1, 'Select one WebCrypto pair per process: jsVsNative, scalarVsNative or wasmVsNative');
  assert(modes.length === 1 && modes[0] === 'gcm' && directions.length === 1 && directions[0] === 'encrypt',
    'Browser-native timing supports AES-GCM encryption');
}
assert([128, 192, 256].includes(keyBits), 'BENCH_KEY_BITS must be 128, 192, or 256');
assert(dir && process.env.PLAYWRIGHT, 'Set build and browser environment variables as documented');
const entries = referenceEntries(names), references = referenceMetadata(entries);
const pattern = process.env.BENCH_PATTERN || 'random';
const tmp = join(dir, 'browser'); mkdirSync(tmp, { recursive: true }); process.env.TMPDIR = tmp;
const resources = { '/cipherlet.js': readFileSync(join(dir, 'cipherlet.js')) };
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
  assert(process.env.ESBUILD, 'Set ESBUILD to bundle browser reference libraries');
  const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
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
const binaries = loadModules(dir);
if (names.includes('mergedScalar')) Object.assign(binaries, loadAESModeModules(dir));
const modules = Object.fromEntries(Object.entries(binaries).map(([key, bytes]) => [key, [...bytes]]));
const html = '<!doctype html>' + Object.keys(resources).map(path => '<script' + (path === '/asmcrypto.js' ? ' type="module"' : '') + ' src="' + path + '"></script>').join('');
for (const name of ['cases', 'measure'])
  resources['/' + name + '.mjs'] = readFileSync(new URL('./' + name + '.mjs', import.meta.url));
const server = createServer((req, res) => {
  res.setHeader('Content-Type', resources[req.url] ? 'text/javascript' : 'text/html');
  res.end(resources[req.url] || html);
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await launchBrowser(tmp);
try {
  const page = await browser.newPage();
  page.on('console', message => console.log(message.text()));
  await page.goto('http://127.0.0.1:' + server.address().port);
  const report = await page.evaluate(async ({ binaries, duration, warmup, reverse, samples, sizes, modes, directions, comparisons, names, vectors, keyBits, capacity, pattern, references, libraryNames }) => {
    capacity = capacity || Math.max(...sizes);
    if (capacity < Math.max(...sizes)) throw new Error('BENCH_CAPACITY must cover every input');
    const modules = Object.fromEntries(Object.entries(binaries).map(([k, v]) => [k, new Uint8Array(v)]));
    const scalarModules = { ...modules }; delete scalarModules.ctrSimd; delete scalarModules.inverseSimd; delete scalarModules.forwardSimd;
    const { createMergedScalar, fixture, makeRun, selectedAesSimd, supports, verifyRun, verifyBytes } = await import('/cases.mjs');
    const { measureRuns, measureAsyncBaseline } = await import('/measure.mjs');
    const { key, iv16, iv12, aad } = fixture(keyBits, 0, pattern);
    const nativeKey = names.includes('native')
      ? await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']) : null;
    const libraries = Object.fromEntries(libraryNames.map(name => [name, globalThis[name]]));
    const contextSets = new Map();
    function contextsFor(mode) {
      if (!contextSets.has(mode)) {
        contextSets.set(mode, Object.fromEntries(names.filter(name => ['js', 'scalar', 'wasm'].includes(name)).map(name => [name, cipherlet.createAES(key, {
          backend: name === 'js' ? 'js' : 'wasm', modules: name === 'scalar' ? scalarModules : modules,
          capacity, gcm: mode === 'gcm'
        })])));
      }
      return contextSets.get(mode);
    }
    const rows = [];
    for (const size of sizes) {
      const { input } = fixture(keyBits, size, pattern);
      for (const mode of modes) {
        const active = comparisons.filter(c => supports(c.baseline, mode) && supports(c.candidate, mode));
        if (!active.length) continue;
        const activeNames = [...new Set(active.flatMap(c => [c.baseline, c.candidate]))];
        const contexts = contextsFor(mode);
        const iv = mode === 'gcm' ? iv12 : iv16;
        const ciphertext = new Uint8Array(vectors[mode + size]);
        for (const direction of directions) {
          const source = direction === 'encrypt' ? input : ciphertext, expected = direction === 'encrypt' ? ciphertext : input;
          const mergedScalar = activeNames.includes('mergedScalar')
            ? createMergedScalar(cipherlet, modules, mode, direction, key, capacity) : null;
          const operationContexts = mergedScalar ? { ...contexts, mergedScalar } : contexts;
          const backendTargets = { cipherletSimd: selectedAesSimd(contexts.wasm, modules, mode, direction),
            mergedScalar: !!mergedScalar, awasmSimd: references.awasm?.backendSimd?.[mode] };
          const runs = activeNames.filter(name => name !== 'native').map(name =>
            makeRun(name, operationContexts, libraries, { mode, direction, key, iv, aad, source, expected }));
          for (const run of runs) verifyRun(run, expected);
          const algorithm = { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 };
          const encrypt = () => crypto.subtle.encrypt(algorithm, nativeKey, source);
          if (nativeKey) verifyBytes('SubtleCrypto', new Uint8Array(await encrypt()), expected);
          const startedAt = Date.now();
          const options = { samples, duration, warmup, reverse, comparisons: active };
          const measurement = nativeKey ? await measureAsyncBaseline(encrypt, runs[0].fn, active[0], options)
            : measureRuns(runs, options);
          const finishedAt = Date.now();
          if (nativeKey) verifyBytes('SubtleCrypto', new Uint8Array(await encrypt()), expected);
          for (const run of runs) { verifyRun(run, expected); run.dispose?.(); }
          if (mergedScalar) mergedScalar.destroy();
          const row = { size, mode, direction, backendTargets, startedAt, finishedAt, ...measurement };
          const summary = Object.entries(measurement.comparisons).map(([name, c]) => `${name} ${c.median.toFixed(2)}x (95% lower ${c.lower95.toFixed(2)}x, ${c.stable ? 'stable' : 'noisy'})`).join('; ');
          rows.push(row); console.log(`${size} ${mode} ${direction}: ${summary}`);
        }
      }
    }
    for (const contextSet of contextSets.values()) for (const ctx of Object.values(contextSet)) ctx.destroy();
    return { engine: navigator.userAgent, samples, sampleMilliseconds: duration, warmupMilliseconds: warmup, reverse, keyBits, capacity, pattern, references, simd: rows.some(row => row.backendTargets.cipherletSimd),
      policy: nativeKey ? 'SubtleCrypto.encrypt: retained CryptoKey, one awaited call per message, native output allocation; cipherlet: retained key, synchronous call, reused output'
        : 'warm public APIs; cipherlet and StableLib retain keys; awasm clone retains key/IV/AAD; caller outputs where supported; complete streaming calls; no workers', results: rows };
  }, { binaries: modules, keyBits, capacity: Number(process.env.BENCH_CAPACITY || 0), duration, warmup, reverse, samples: Number(process.env.BENCH_SAMPLES || 15), sizes, modes, directions, comparisons, names, vectors, pattern, references, libraryNames: Object.keys(grouped) });
  report.browserVersion = browser.version();
  assert(report.results.length, 'No supported benchmark cases selected');
  writeFileSync(resolve(dir, 'browser-benchmark.json'), JSON.stringify(report, null, 2) + '\n');
  if (process.env.BENCH_GATE === '1' && report.results.some(r => Object.values(r.comparisons).some(c => !c.stable || c.lower95 <= 1))) process.exitCode = 1;
  if (process.env.BENCH_VARIANT_GATE === '1' && !passesAesVariantGate(report.results)) process.exitCode = 1;
} finally { await browser.close(); server.close(); }
