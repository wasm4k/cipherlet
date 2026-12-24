// Copy-free scalar kernel diagnostics, separately verified and timed.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { createCipheriv } from 'node:crypto';
import { launchBrowser } from '../tools/browser.mjs';
import { runKernelCases } from './kernel-cases.mjs';
import { fixture } from './cases.mjs';
import { salsaOracle } from '../test/salsa-vectors.mjs';
import { referenceMetadata } from './references.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir && process.env.AWASM_NOBLE, 'Set CRYPTO4K_BUILD_DIR and AWASM_NOBLE');
const root = dirname(resolve(process.env.AWASM_NOBLE));
const cipher = process.env.BENCH_CIPHER || 'chacha', mode = process.env.BENCH_MODES || 'xor';
assert(['chacha', 'salsa'].includes(cipher) && ['xor', 'poly1305'].includes(mode));
const stem = mode === 'poly1305' ? 'poly1305' : cipher + '20';
const definition = join(root, mode === 'xor' ? 'ciphers.js' : 'hashes.js');
const referenceEntry = join(root, 'targets/wasm', stem + '.js');
const references = referenceMetadata({ awasm: { entry: resolve(process.env.AWASM_NOBLE), backends: { [mode]: stem } } });
assert(references.awasm.scalarBuild?.modules[stem]?.simd === false, 'Use an audited scalar reference');
const ours = [...readFileSync(join(dir, cipher + '.wasm'))], f = fixture(256, 0);
const options = { cipher, mode, key: [...f.key], nonce: [...(cipher === 'salsa' ? f.iv16.subarray(0, 8) : f.iv12)],
  reverse: process.env.BENCH_REVERSE === '1',
  warmup: process.env.BENCH_WARMUP_MS === undefined ? undefined : Number(process.env.BENCH_WARMUP_MS),
  samples: +(process.env.BENCH_SAMPLES || 15), duration: +(process.env.BENCH_MS || 200) };
const sizes = (process.env.BENCH_SIZES || '4096,65216').split(',').map(Number), vectors = {};
for (const size of sizes) {
  assert(size > 0 && size <= 65216 && size % 64 === 0);
  const input = new Uint8Array(size);
  if (mode === 'poly1305') {
    // Independent integer-polynomial oracle, using BigInt only in the harness.
    const le = a => [...a].reduceRight((x, b) => x * 256n + BigInt(b), 0n);
    const r = le(f.key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
    let h = 0n;
    for (let i = 0; i < size; i += 16) h = ((h + (1n << 128n)) * r) % ((1n << 130n) - 5n);
    h += le(f.key.subarray(16));
    vectors[size] = Array.from({ length: 16 }, (_, i) => Number((h >> BigInt(i * 8)) & 255n));
  } else if (cipher === 'salsa') vectors[size] = [...salsaOracle(f.key, new Uint8Array(options.nonce), input, 1, 0)];
  else {
    const iv = new Uint8Array(16); iv[0] = 1; iv.set(f.iv12, 4);
    const c = createCipheriv('chacha20', f.key, iv);
    vectors[size] = [...Buffer.concat([c.update(input), c.final()])];
  }
}
let results, engine;
if (!process.argv.includes('--browser')) {
  const reference = { core: (await import(pathToFileURL(referenceEntry))).default,
    definition: (await import(pathToFileURL(definition)))[stem] };
  results = sizes.map(size => runKernelCases(new Uint8Array(ours), reference, { ...options, size }, vectors[size]));
  engine = process.version;
} else {
  const esbuild = await import(pathToFileURL(process.env.ESBUILD));
  const resources = {};
  for (const [name, config] of Object.entries({
    helper: { entryPoints: [resolve('bench/kernel-cases.mjs')] },
    reference: { stdin: { contents: `export {default as core} from ${JSON.stringify(referenceEntry)}; export {${stem} as definition} from ${JSON.stringify(definition)};`, resolveDir: process.cwd() } }
  })) resources['/' + name + '.js'] = (await esbuild.build({ ...config, bundle: true, format: 'iife', globalName: name, write: false, tsconfigRaw: {} })).outputFiles[0].text;
  const server = createServer((req, res) => { res.setHeader('Content-Type', resources[req.url] ? 'text/javascript' : 'text/html'); res.end(resources[req.url] || '<!doctype html><script src="/reference.js"></script><script src="/helper.js"></script>'); });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const browser = await launchBrowser(join(dir, 'browser-kernels'));
  try {
    const page = await browser.newPage(); await page.goto('http://127.0.0.1:' + server.address().port);
    const report = await page.evaluate(({ ours, options, sizes, vectors }) => ({
      engine: navigator.userAgent,
      results: sizes.map(size => helper.runKernelCases(new Uint8Array(ours), reference, { ...options, size }, vectors[size]))
    }), { ours, options, sizes, vectors });
    ({ results, engine } = report);
  } finally { await browser.close(); server.close(); }
}
writeFileSync(join(dir, 'kernel-benchmark.json'), JSON.stringify({ engine, options, references,
  policy: 'private scalar kernels; fixed complete blocks; zero message; no copies or public framing; independent oracle before/after timing', results }, null, 2) + '\n');
for (const row of results) {
  const c = row.comparisons.scalarKernelVsScalarAwasm;
  console.log(row.cipher, row.mode, row.size, c.median.toFixed(3) + 'x',
    '[' + c.lower95.toFixed(3) + ', ' + c.upper95.toFixed(3) + ']', c.stable ? 'stable' : 'noisy');
}
