// Browser-only harness uses async WebCrypto as an independent oracle. The
// library, its initialization and all calls under test remain synchronous.
import assert from 'node:assert/strict';
import { launchBrowser } from '../tools/browser.mjs';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createServer } from 'node:http';
import { resolve, join } from 'node:path';
import { createCipheriv } from 'node:crypto';
import { loadModules, loadAESModeModules, loadChaChaModules, loadSalsaModules } from '../tools/modules.mjs';
import { chachaVectors, checkChaCha } from './chacha-vectors.mjs';
import { salsaVectors, checkSalsa } from './salsa-vectors.mjs';
import { aesModeVectors, checkAESModes } from './aes-modes-vectors.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir && process.env.PLAYWRIGHT, 'Set CRYPTO4K_BUILD_DIR, PLAYWRIGHT and a browser executable');
const modules = Object.fromEntries(Object.entries({ ...loadModules(dir), ...loadAESModeModules(dir),
  ...loadChaChaModules(dir), ...loadSalsaModules(dir) }).map(([key, bytes]) => [key, [...bytes]]));
const aes192 = Object.fromEntries(['ctr', 'cbc', 'gcm'].map(mode => {
  const iv = new Uint8Array(mode === 'gcm' ? 12 : 16);
  const cipher = createCipheriv('aes-192-' + mode, new Uint8Array(24), iv);
  const out = Buffer.concat([cipher.update(new Uint8Array(17)), cipher.final()]);
  return [mode, [...(mode === 'gcm' ? Buffer.concat([out, cipher.getAuthTag()]) : out)]];
}));
const tmp = join(dir, 'browser'); mkdirSync(tmp, { recursive: true });
process.env.TMPDIR = tmp;
const server = createServer((req, res) => {
  res.setHeader('Content-Type', req.url === '/cipherlet.js' ? 'text/javascript' : 'text/html');
  res.end(req.url === '/cipherlet.js' ? readFileSync(resolve(dir, 'cipherlet.js')) : '<!doctype html><script src="/cipherlet.js"></script>');
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const browser = await launchBrowser(tmp);
try {
  const page = await browser.newPage();
  await page.goto('http://127.0.0.1:' + server.address().port);
  await page.addScriptTag({ content: 'window.checkChaCha = ' + checkChaCha.toString() + ';' });
  await page.addScriptTag({ content: 'window.checkSalsa = ' + checkSalsa.toString() + '; window.checkAESModes = ' + checkAESModes.toString() + ';' });
  // Send fixtures as JSON: recursive protocol serialization creates an object
  // per byte and can exhaust Node's heap for the chunk-boundary vectors.
  const report = await page.evaluate(async serialized => {
    const { binaries, aes192, chacha, xchacha, salsa, aesModes } = JSON.parse(serialized);
    const modules = Object.fromEntries(Object.entries(binaries).map(([k, v]) => [k, new Uint8Array(v)]));
    const scalarModules = { ...modules }; delete scalarModules.ctrSimd; delete scalarModules.inverseSimd; delete scalarModules.forwardSimd;
    const equal = (a, b) => { if (a.length !== b.length || !a.every((x, i) => x === b[i])) throw new Error('ciphertext mismatch'); };
    let checks = 0;
    const memory = new WebAssembly.Memory({ initial: 2, maximum: 2 }), instances = {};
    for (const name of ['aes', 'inverse', 'ctr', 'ghash']) {
      instances[name] = new WebAssembly.Instance(new WebAssembly.Module(modules[name]), { e: { m: memory } });
    }
    let prior;
    for (const length of [16, 32]) {
      const key = crypto.getRandomValues(new Uint8Array(length)), iv = new Uint8Array(12), data = new Uint8Array(65);
      const ctx = cipherlet.createAES(key, { backend: 'wasm', instances }), out = new Uint8Array(81);
      if (prior) prior.destroy();
      ctx.gcmEncrypt(iv, data, out);
      const imported = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
      equal(out, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, imported, data)));
      ctx.destroy(); prior = ctx;
      if (!new Uint8Array(memory.buffer).every(value => value === 0)) throw new Error('instance memory not erased');
      checks++;
    }
    // Fail if crypto setup or cipher calls touch any asynchronous API.
    const savedPromise = window.Promise, savedCompile = WebAssembly.compile, savedInstantiate = WebAssembly.instantiate;
    const forbidden = () => { throw new Error('asynchronous library initialization'); };
    for (const variant of ['scalar', 'js', ...(modules.ctrSimd ? ['simd'] : []),
      ...(modules.inverseSimd ? ['inverse-only'] : []), 'prepared']) {
      const backend = variant === 'js' ? 'js' : 'wasm', selectedModules = variant === 'simd' ? modules :
        variant === 'prepared' ? cipherlet.prepareModules(modules) :
          variant === 'inverse-only' ? { ...scalarModules, inverseSimd: modules.inverseSimd } : scalarModules;
      // Chromium SubtleCrypto omits AES-192; check it against Node-generated vectors.
      const ctx192 = cipherlet.createAES(new Uint8Array(24), { backend, modules: selectedModules });
      for (const mode of ['ctr', 'cbc', 'gcm']) {
        const out = new Uint8Array(aes192[mode].length), iv = new Uint8Array(mode === 'gcm' ? 12 : 16), input = new Uint8Array(17);
        if (mode === 'ctr') ctx192.ctr(iv, input, out);
        else if (mode === 'cbc') ctx192.cbcEncrypt(iv, input, out);
        else ctx192.gcmEncrypt(iv, input, out);
        equal(out, new Uint8Array(aes192[mode])); checks++;
      }
      ctx192.destroy();
      for (const keySize of [16, 32]) {
        const key = crypto.getRandomValues(new Uint8Array(keySize));
        window.Promise = forbidden; WebAssembly.compile = forbidden; WebAssembly.instantiate = forbidden;
        const ctx = cipherlet.createAES(key, { backend, modules: selectedModules, capacity: 65536 });
        window.Promise = savedPromise; WebAssembly.compile = savedCompile; WebAssembly.instantiate = savedInstantiate;
        if (ctx.backend !== backend) throw new Error('unexpected backend');
        if (ctx.simd !== (variant === 'simd' || variant === 'inverse-only' || (variant === 'prepared' && !!(modules.ctrSimd || modules.inverseSimd)))) throw new Error('unexpected SIMD selection');
        for (const size of [0, 1, 15, 16, 17, 255, 256, 257, 384, 512, 1024, 1500, 4095, 4096, 4097, 53247, 53248, 53249, 65536]) {
          const input = crypto.getRandomValues(new Uint8Array(size)), iv = crypto.getRandomValues(new Uint8Array(16));
          const aad = crypto.getRandomValues(new Uint8Array(31));
          for (const mode of ['ctr', 'cbc', 'gcm']) {
            const algorithm = mode === 'ctr' ? { name: 'AES-CTR', counter: iv, length: 128 } : mode === 'cbc' ? { name: 'AES-CBC', iv } : { name: 'AES-GCM', iv: iv.subarray(0, 12), additionalData: aad };
            const imported = await crypto.subtle.importKey('raw', key, algorithm.name, false, ['encrypt', 'decrypt']);
            const expected = new Uint8Array(await crypto.subtle.encrypt(algorithm, imported, input));
            const out = new Uint8Array(expected.length), plain = new Uint8Array(mode === 'cbc' ? expected.length : input.length);
            window.Promise = forbidden; WebAssembly.compile = forbidden; WebAssembly.instantiate = forbidden;
            const n = mode === 'ctr' ? ctx.ctr(iv, input, out) : mode === 'cbc' ? ctx.cbcEncrypt(iv, input, out) : ctx.gcmEncrypt(algorithm.iv, input, out, aad);
            const p = mode === 'ctr' ? ctx.ctr(iv, out, plain) : mode === 'cbc' ? ctx.cbcDecrypt(iv, out, plain) : ctx.gcmDecrypt(algorithm.iv, out, plain, aad);
            window.Promise = savedPromise; WebAssembly.compile = savedCompile; WebAssembly.instantiate = savedInstantiate;
            equal(out.subarray(0, n), expected); equal(plain.subarray(0, p), input);
            equal(new Uint8Array(await crypto.subtle.decrypt(algorithm, imported, out)), input); checks += 3;
            if (mode === 'gcm') { out[out.length - 1] ^= 1; plain.fill(0x5a); if (ctx.gcmDecrypt(algorithm.iv, out, plain, aad) !== -1 || !plain.every(x => x === 0x5a)) throw new Error('authentication failure'); checks++; }
          }
        }
        ctx.destroy();
      }
    }
    if (modules.ctrSimd) {
      const savedValidate = WebAssembly.validate;
      WebAssembly.validate = () => false;
      const fallback = cipherlet.createAES(new Uint8Array(16), { backend: 'wasm', modules });
      WebAssembly.validate = savedValidate;
      if (fallback.simd || fallback.backend !== 'wasm') throw new Error('missing scalar fallback');
      const plain = new Uint8Array(4097), counter = new Uint8Array(16), output = new Uint8Array(plain.length);
      fallback.ctr(counter, plain, output);
      const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-CTR', false, ['encrypt']);
      equal(output, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 128 }, key, plain)));
      fallback.destroy(); checks++;
    }
    const exactCtrKey = crypto.getRandomValues(new Uint8Array(32));
    const exactCtr = cipherlet.createAESCipher('ctr', exactCtrKey, {
      modules: { kernel: modules.aesCtr, kernelSimd: modules.aesCtrSimd }
    });
    if (exactCtr.simd !== !!modules.aesCtrSimd) throw new Error('unexpected standalone CTR selection');
    for (const size of [1, 16, 128, 257, 4097]) {
      const input = crypto.getRandomValues(new Uint8Array(size)), counter = crypto.getRandomValues(new Uint8Array(16));
      const imported = await crypto.subtle.importKey('raw', exactCtrKey, 'AES-CTR', false, ['encrypt']);
      const expected = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 128 }, imported, input));
      const output = new Uint8Array(size);
      if (exactCtr.encrypt(counter, input, output) !== size) throw new Error('exact CTR SIMD length');
      equal(output, expected); checks++;
    }
    exactCtr.destroy();
    window.Promise = forbidden; WebAssembly.compile = forbidden; WebAssembly.instantiate = forbidden;
    const chachaChecks = window.checkChaCha(cipherlet, { chacha: modules.chacha, chachaSimd: modules.chachaSimd }, chacha);
    const xchachaChecks = window.checkChaCha(cipherlet, { chacha: modules.chacha, chachaSimd: modules.chachaSimd }, xchacha, true);
    window.Promise = savedPromise; WebAssembly.compile = savedCompile; WebAssembly.instantiate = savedInstantiate;
    window.Promise = forbidden; WebAssembly.compile = forbidden; WebAssembly.instantiate = forbidden;
    const salsaChecks = window.checkSalsa(cipherlet, modules, salsa);
    const aesModeChecks = window.checkAESModes(cipherlet, modules, aesModes);
    const prepared = cipherlet.prepareModules(modules);
    const preparedChecks = window.checkChaCha(cipherlet, prepared, chacha) +
      window.checkChaCha(cipherlet, prepared, xchacha, true) +
      window.checkSalsa(cipherlet, prepared, salsa) + window.checkAESModes(cipherlet, prepared, aesModes);
    window.Promise = savedPromise; WebAssembly.compile = savedCompile; WebAssembly.instantiate = savedInstantiate;
    let kwChecks = 0;
    for (const keyLength of [16, 32]) for (const backend of ['js', 'wasm']) {
      const key = crypto.getRandomValues(new Uint8Array(keyLength)), raw = crypto.getRandomValues(new Uint8Array(32));
      const wrapping = await crypto.subtle.importKey('raw', key, 'AES-KW', false, ['wrapKey', 'unwrapKey']);
      const target = await crypto.subtle.importKey('raw', raw, 'AES-GCM', true, ['encrypt']);
      const expected = new Uint8Array(await crypto.subtle.wrapKey('raw', target, wrapping, 'AES-KW'));
      const context = cipherlet.createAES(key, { backend, modules }), out = new Uint8Array(40), plain = new Uint8Array(32);
      context.kwWrap(raw, out); equal(out, expected);
      const unwrapped = await crypto.subtle.unwrapKey('raw', out, wrapping, 'AES-KW', 'AES-GCM', true, ['encrypt']);
      equal(new Uint8Array(await crypto.subtle.exportKey('raw', unwrapped)), raw);
      if (context.kwUnwrap(expected, plain) !== 32) throw new Error('KW length'); equal(plain, raw);
      context.destroy(); kwChecks += 3;
    }
    let chachaSubtle = false;
    try {
      const v = chacha[10];
      const key = await crypto.subtle.importKey('raw', new Uint8Array(v.key), 'ChaCha20-Poly1305', false, ['encrypt']);
      equal(new Uint8Array(await crypto.subtle.encrypt({ name: 'ChaCha20-Poly1305', iv: new Uint8Array(v.nonce),
        additionalData: new Uint8Array(v.aad) }, key, new Uint8Array(v.input))), new Uint8Array(v.sealed));
      chachaSubtle = true;
    } catch (error) { if (error.name !== 'NotSupportedError') throw error; }
    return { checks, chachaChecks, xchachaChecks, salsaChecks, aesModeChecks, preparedChecks, kwChecks, chachaSubtle, userAgent: navigator.userAgent, syncInitialization: true };
  }, JSON.stringify({ binaries: modules, aes192, chacha: chachaVectors(), xchacha: chachaVectors(true), salsa: salsaVectors(), aesModes: aesModeVectors() }));
  writeFileSync(resolve(dir, 'browser-result.json'), JSON.stringify(report, null, 2) + '\n');
  console.log(`${process.env.BROWSER_ENGINE || 'chromium'}: ${report.checks} AES, ${report.chachaChecks} ChaCha and ${report.xchachaChecks} XChaCha checks passed; ${report.salsaChecks} Salsa, ${report.aesModeChecks} AES modes, ${report.preparedChecks} prepared-module checks, ${report.kwChecks} SubtleCrypto KW; synchronous initialization; ChaCha SubtleCrypto: ${report.chachaSubtle}`);
} finally {
  await browser.close(); server.close();
}
