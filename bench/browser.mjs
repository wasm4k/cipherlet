// Real-browser counterpart to the Node benchmark; generated files stay in scratch.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
const dir = process.env.CRYPTO4K_BUILD_DIR;
const keyBits = Number(process.env.BENCH_KEY_BITS || 256);
assert([128, 192, 256].includes(keyBits), 'BENCH_KEY_BITS must be 128, 192, or 256');
assert(dir && process.env.ESBUILD && process.env.PLAYWRIGHT && process.env.CHROMIUM && process.env.AWASM_NOBLE,
  'Set build, bundler, browser and reference environment variables as documented');
const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
const { chromium } = await import(pathToFileURL(resolve(process.env.PLAYWRIGHT)));
const tmp = join(dir, 'browser'); mkdirSync(tmp, { recursive: true }); process.env.TMPDIR = tmp;
const resources = { '/crypto4k.js': readFileSync(join(dir, 'crypto4k.js')) };
for (const [name, entry] of [['noble', process.env.NOBLE_CIPHERS || 'references/noble-ciphers/src/aes.ts'], ['awasm', process.env.AWASM_NOBLE]]) {
  const bundle = await esbuild.build({ stdin: { contents: 'export {ctr,cbc,gcm} from ' + JSON.stringify(resolve(entry)), resolveDir: process.cwd() }, bundle: true, format: 'iife', globalName: name, target: 'es2022', tsconfigRaw: {}, write: false });
  resources['/' + name + '.js'] = bundle.outputFiles[0].text;
  writeFileSync(join(dir, 'reference-' + name + '.js'), bundle.outputFiles[0].text);
}
const modules = Object.fromEntries(['aes', 'inverse', 'ctr', 'ghash'].map(n => [n, [...readFileSync(resolve(dir, n + '.wasm'))]]));
const server = createServer((req, res) => {
  res.setHeader('Content-Type', resources[req.url] ? 'text/javascript' : 'text/html');
  res.end(resources[req.url] || '<!doctype html><script src="/crypto4k.js"></script><script src="/noble.js"></script><script src="/awasm.js"></script>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM, headless: true,
  env: { ...process.env, TMPDIR: tmp, XDG_CONFIG_HOME: tmp, XDG_CACHE_HOME: tmp, XDG_RUNTIME_DIR: tmp } });
try {
  const page = await browser.newPage();
  page.on('console', message => console.log(message.text()));
  await page.goto('http://127.0.0.1:' + server.address().port);
  const report = await page.evaluate(({ binaries, duration, samples, sizes, modes, keyBits }) => {
    const modules = Object.fromEntries(Object.entries(binaries).map(([k, v]) => [k, new Uint8Array(v)]));
    const key = new Uint8Array(keyBits / 8).fill(37), iv16 = new Uint8Array(16).fill(81), iv12 = iv16.subarray(0, 12), aad = new Uint8Array(32).fill(7);
    const contexts = Object.fromEntries(['js', 'wasm'].map(backend => [backend, crypto4k.createAES(key, { backend, modules, capacity: Math.max(...sizes) })]));
    function measure(fn) {
      let count = 0, elapsed, start = performance.now();
      do { for (let i = 0; i < 8; i++) fn(); count += 8; elapsed = performance.now() - start; } while (elapsed < duration);
      return elapsed * 1e6 / count;
    }
    const median = a => a.sort((a, b) => a - b)[Math.floor(a.length / 2)];
    const rows = [];
    for (const size of sizes) {
      const input = new Uint8Array(size).fill(0x63);
      for (const mode of modes) {
        const iv = mode === 'gcm' ? iv12 : iv16;
        const ciphertext = noble[mode](key, iv, mode === 'gcm' ? aad : undefined).encrypt(input);
        for (const direction of ['encrypt', 'decrypt']) {
          const source = direction === 'encrypt' ? input : ciphertext, expected = direction === 'encrypt' ? ciphertext : input;
          const runs = ['js', 'wasm', 'noble', 'awasm'].map(name => {
            const out = new Uint8Array(direction === 'encrypt' ? ciphertext.length : mode === 'cbc' ? ciphertext.length : input.length);
            let fn, result;
            if (name === 'js' || name === 'wasm') {
              const ctx = contexts[name];
              fn = mode === 'ctr' ? () => ctx.ctr(iv, source, out) : mode === 'cbc' ? () => ctx[direction === 'encrypt' ? 'cbcEncrypt' : 'cbcDecrypt'](iv, source, out) : () => ctx[direction === 'encrypt' ? 'gcmEncrypt' : 'gcmDecrypt'](iv, source, out, aad);
              result = out.subarray(0, fn());
            } else {
              const reference = name === 'noble' ? noble : awasm;
              fn = mode === 'gcm' ? () => reference.gcm(key, iv, aad)[direction](source) : () => reference[mode](key, iv)[direction](source, out);
              result = fn();
            }
            if (result.length !== expected.length || !result.every((x, i) => x === expected[i])) throw new Error('benchmark mismatch');
            measure(fn); return { name, fn, ns: [] };
          });
          for (let s = 0; s < samples; s++) for (let i = 0; i < runs.length; i++) { const r = runs[(s + i) % runs.length]; r.ns.push(measure(r.fn)); }
          const ns = Object.fromEntries(runs.map(r => [r.name, median(r.ns)]));
          const row = { size, mode, direction, ns, jsVsNoble: ns.noble / ns.js, wasmVsAwasm: ns.awasm / ns.wasm };
          rows.push(row); console.log(`${size} ${mode} ${direction}: JS/noble ${row.jsVsNoble.toFixed(2)}x; Wasm/awasm ${row.wasmVsAwasm.toFixed(2)}x`);
        }
      }
    }
    for (const ctx of Object.values(contexts)) ctx.destroy();
    return { engine: navigator.userAgent, samples, sampleMilliseconds: duration, keyBits,
      policy: 'warm public APIs; crypto-4k retains expanded keys; reference GCM allocates output; all other outputs reused', results: rows };
  }, { binaries: modules, keyBits, duration: Number(process.env.BENCH_MS || 25), samples: Number(process.env.BENCH_SAMPLES || 5), sizes: (process.env.BENCH_SIZES || '16,1024,16384,65536,1048576').split(',').map(Number), modes: (process.env.BENCH_MODES || 'ctr,cbc,gcm').split(',') });
  writeFileSync(resolve(dir, 'browser-benchmark.json'), JSON.stringify(report, null, 2) + '\n');
  if (process.env.BENCH_GATE === '1' && report.results.some(r => r.jsVsNoble <= 1 || r.wasmVsAwasm <= 1)) process.exitCode = 1;
} finally { await browser.close(); server.close(); }
