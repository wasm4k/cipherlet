// Warm context creation, first operation, and destruction; generated output only.
import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import lib from '../test/library.js';
import { loadModules, loadChaChaModules, loadSalsaModules } from '../tools/modules.mjs';
import { launchBrowser } from '../tools/browser.mjs';
import { salsaOracle, secretboxOracle } from '../test/salsa-vectors.mjs';
import { xchachaKey } from '../test/chacha-vectors.mjs';
import { fixture } from './cases.mjs';
import { measureSetup } from './setup-cases.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
const modules = { ...loadModules(dir), ...loadChaChaModules(dir), ...loadSalsaModules(dir) };
const size = Number(process.env.BENCH_SETUP_SIZE || 64);
assert(Number.isInteger(size) && size >= 16 && size <= 1048576, 'Use a setup input size from 16 to 1048576');
const { input, iv16, iv12 } = fixture(256, size);
const vectors = [];
for (const [algorithm, gcm] of [['aes', false], ['aes', true], ['xts', false], ['chacha', false],
  ['xchacha', false], ['salsa', false], ['xsalsa', false]]) {
  const { key } = fixture(algorithm === 'xts' ? 512 : 256, size);
  let nonce;
  if (algorithm === 'xsalsa' || algorithm === 'xchacha') {
    nonce = new Uint8Array([...iv16, ...iv12.subarray(0, 8)]);
  } else if (algorithm === 'salsa') {
    nonce = iv16.subarray(0, 8);
  } else if (algorithm === 'xts' || (algorithm === 'aes' && !gcm)) {
    nonce = iv16;
  } else {
    nonce = iv12;
  }
  let expected;
  if (algorithm === 'xsalsa') {
    expected = secretboxOracle(key, nonce, input);
  } else if (algorithm === 'salsa') {
    expected = salsaOracle(key, nonce, input);
  } else {
    const nativeKey = algorithm === 'xchacha' ? xchachaKey(key, nonce) : key;
    const nativeNonce = algorithm === 'xchacha' ? new Uint8Array(12) : nonce;
    if (algorithm === 'xchacha') nativeNonce.set(nonce.subarray(16), 4);
    let cipherName = 'chacha20-poly1305';
    if (algorithm === 'aes') cipherName = gcm ? 'aes-256-gcm' : 'aes-256-ctr';
    else if (algorithm === 'xts') cipherName = 'aes-256-xts';
    const cipher = createCipheriv(cipherName, nativeKey, nativeNonce);
    const chunks = [cipher.update(input), cipher.final()];
    if (gcm || ['chacha', 'xchacha'].includes(algorithm)) chunks.push(cipher.getAuthTag());
    expected = Buffer.concat(chunks);
  }
  vectors.push({ algorithm, gcm, key: [...key], nonce: [...nonce], input: [...input], expected: [...expected] });
}
const options = {
  samples: Number(process.env.BENCH_SAMPLES || 15),
  duration: Number(process.env.BENCH_MS || 100),
  batchSize: Number(process.env.BENCH_SETUP_BATCH || 8),
  preparedModules: process.env.BENCH_PREPARED === '1',
  backends: (process.env.BENCH_BACKENDS || 'js,scalar,wasm').split(',')
};
let results, engine;
if (!process.argv.includes('--browser')) {
  results = measureSetup(lib, modules, vectors, options);
  engine = process.version;
} else {
  assert(process.env.ESBUILD, 'Set ESBUILD');
  const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
  const helper = await esbuild.build({
    entryPoints: ['bench/setup-cases.mjs'],
    bundle: true,
    format: 'iife',
    globalName: 'setupBench',
    write: false
  });
  const resources = {
    '/library.js': readFileSync(join(dir, 'cipherlet.js')),
    '/helper.js': helper.outputFiles[0].text
  };
  const html = '<!doctype html><script src="/library.js"></script><script src="/helper.js"></script>';
  const server = createServer((request, response) => {
    response.setHeader('Content-Type', resources[request.url] ? 'text/javascript' : 'text/html');
    response.end(resources[request.url] || html);
  });
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  let browser;
  try {
    browser = await launchBrowser(join(dir, 'setup-browser'));
    const page = await browser.newPage();
    page.on('console', message => console.log(message.text()));
    await page.goto('http://127.0.0.1:' + server.address().port);
    ({ results, engine } = await page.evaluate(({ modules, vectors, options }) => {
      const bytes = Object.fromEntries(Object.entries(modules).map(([name, data]) =>
        [name, new Uint8Array(data)]));
      return {
        results: setupBench.measureSetup(cipherlet, bytes, vectors, options),
        engine: navigator.userAgent
      };
    }, {
      modules: Object.fromEntries(Object.entries(modules).map(([name, data]) => [name, [...data]])),
      vectors,
      options
    }));
  } finally {
    if (browser) await browser.close();
    server.close();
  }
}
const report = process.argv.includes('--browser') ? 'setup-browser-benchmark.json' : 'setup-benchmark.json';
writeFileSync(join(dir, report), JSON.stringify({
  engine,
  options,
  policy: 'warm process and compilation caches; ' + (options.preparedModules ? 'explicitly reused compiled modules; ' : 'module construction per context; ') +
    'new context and key expansion each iteration; ' +
    'first operation and destruction timed separately; no forced GC; fixed bounded batch; oracle checks outside timing',
  results
}, null, 2) + '\n');
