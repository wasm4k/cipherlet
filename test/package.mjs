// Exercise the installed tarball, including module resolution and browser CSP.
import assert from 'node:assert/strict';
import { createCipheriv, createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import { launchBrowser } from '../tools/browser.mjs';
import { chachaVectors, checkChaCha } from './chacha-vectors.mjs';
import { salsaVectors, checkSalsa } from './salsa-vectors.mjs';
import { aesModeVectors, checkAESModes } from './aes-modes-vectors.mjs';
import { algorithmEntries, entryCode, checkTreeShaking } from './package-tree-shaking.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
assert(process.env.CRYPTO4K_BUILD_DIR && process.env.TSC && process.env.ESBUILD && process.env.ACORN,
  'Set CRYPTO4K_BUILD_DIR, TSC, ESBUILD, ACORN and the browser tool paths');
const build = resolve(process.env.CRYPTO4K_BUILD_DIR);
const sourcePackage = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const tarball = resolve(process.argv[2] || join(build, 'release', sourcePackage.name + '-' + sourcePackage.version + '.tgz'));
const scratch = mkdtempSync(join(build, 'package-test-'));
writeFileSync(join(scratch, 'package.json'), '{"private":true}\n');
execFileSync(process.env.NPM || 'npm', ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', '--package-lock=false', tarball],
  { cwd: scratch, stdio: 'inherit', env: { ...process.env, npm_config_update_notifier: 'false' } });
const installed = join(scratch, 'node_modules', sourcePackage.name);
const metadata = JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8'));
assert.equal(metadata.version, sourcePackage.version);
assert(!metadata.dependencies && !metadata.scripts);

function files(directory, prefix = '') {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const name = prefix + entry.name;
    return entry.isDirectory() ? files(join(directory, entry.name), name + '/') : [name];
  });
}
const inventory = files(installed);
assert(!inventory.some(file => /^(bench|test|tools|src)\/|^dist\/(browser|node)\/|\/index\./.test(file)), 'Only consumer entries are packaged');
const acorn = await import(pathToFileURL(resolve(process.env.ACORN)));
const localDirectories = [root, build, ...['ACORN', 'ESBUILD', 'TSC', 'TERSER', 'PLAYWRIGHT', 'CHROMIUM', 'BROWSER_EXECUTABLE']
  .filter(name => process.env[name]).map(name => dirname(resolve(process.env[name])))];
for (const file of inventory) {
  assert(/^(?:dist\/|wasm\/[^/]+\.wasm$|licenses\/|docs\/(?:usage|performance)\.md$|README\.md$|CHANGELOG\.md$|SECURITY\.md$|PERFORMANCE\.md$|LICENSE$|NOTICE$|package\.json$)/.test(file), file);
  assert(!/(?:manifest|sizes|toolchain)\.json$|\.(?:map|log|wat)$/.test(file), file);
  const bytes = readFileSync(join(installed, file));
  assert(!/\/mnt\/|\/home\/|\/Users\/|sourceMappingURL|sourceURL=/.test(bytes.toString()), file);
  for (const directory of localDirectories) assert(!bytes.includes(directory), 'Local path in ' + file);
  if (/\.(?:mjs|js)$/.test(file)) {
    acorn.parse(bytes.toString(), { ecmaVersion: file.endsWith('.mjs') ? 2015 : 5,
      sourceType: file.endsWith('.mjs') ? 'module' : 'script' });
    if (file.endsWith('.mjs')) assert(!/require\s*\(|module\.exports|(?:^|[^\w$.])exports\.|\/cjs\//.test(bytes.toString()), file);
  }
  if (file.endsWith('.md')) {
    for (const match of bytes.toString().matchAll(/\]\(([^)]+)\)/g)) {
      const target = match[1].split('#')[0];
      if (target && !/^https?:/.test(target)) {
        assert(existsSync(resolve(installed, dirname(file), target)), 'Packaged documentation link: ' + target);
      }
    }
  }
}
assert.deepEqual(readFileSync(join(installed, 'docs/performance.md')), readFileSync(join(root, 'docs/performance.md')),
  'The README links to the tracked snapshot for this package');
if (process.env.CRYPTO4K_REQUIRE_MEASUREMENTS === '1') {
  const report = readFileSync(join(installed, 'PERFORMANCE.md'), 'utf8');
  assert.equal(report, readFileSync(join(build, 'measurements/PERFORMANCE.md'), 'utf8'));
  assert(report.includes('`cipherlet@' + metadata.version + '`'));
  const controls = report.split('\n').filter(line =>
    /^\| (aes\/cbc \| encrypt|wrap\/kwp? \| (encrypt|decrypt)) \| \d+ \| wasmVsScalar \|/.test(line));
  assert.equal(controls.length, 15, 'Three sizes each for CBC encryption and both directions of KW and KWP');
  assert(controls.every(line => line.endsWith('| same scalar kernel (control) |')),
    'Identical scalar kernels must be labelled as controls');
  for (const row of report.split('\n')) {
    if (!/candidate (faster|slower) in this run/.test(row)) continue;
    const [interval, result] = row.split(' | ').slice(-2);
    const [lower, upper] = interval.split('–').map(Number);
    assert(result.includes('faster') ? lower > 1 : upper < 1, 'Printed interval must support the result in ' + row);
  }
  const environment = report.split('\n').find(line => /^Node \d+; /.test(line));
  assert(environment && environment.split('; ').length === 3, 'Performance report exposes more than runtime major and platform architecture');
  assert(!/\bNode v?\d+\.\d+\.\d+\b/.test(report), 'Runtime patch version in performance report');
  assert(!/\b(?:Chrome|Chromium)\s+\d+\.\d+\.\d+\.\d+\b/.test(report), 'Browser build version in performance report');
  assert(!/\bOpenSSL \d+\.\d+\.\d+\b/.test(report), 'Native library patch version in performance report');
  assert(!/\b(?:Intel|AMD|Ryzen|Xeon|i[3579]-\d{4,})\b/i.test(report), 'Host CPU identifier in performance report');
  for (const name of readdirSync(join(installed, 'wasm'))) {
    assert(report.includes(createHash('sha256').update(readFileSync(join(installed, 'wasm', name))).digest('hex')),
      'Measurements identify the shipped binary: ' + name);
  }
}
const require = createRequire(join(scratch, 'consumer.cjs'));
const publicEntries = {
  ...Object.fromEntries(Object.entries(algorithmEntries).map(([entry, value]) => [entry, value.factory])),
  prepare: 'prepareModules',
  'aes-js': 'aesJS', 'aes-wasm': 'aesWasm',
  'xchacha20-wasm-xor': 'createXChaCha20Xor',
  'chacha-js': 'chachaJS', 'chacha-wasm': 'chachaWasm',
  'salsa-js': 'salsaJS', 'salsa-wasm': 'salsaWasm'
};
const cjsAPI = {}, esmAPI = {};
for (const [entry, name] of Object.entries(publicEntries)) {
  cjsAPI[name] = require('cipherlet/' + entry)[name];
  const probe = join(scratch, 'entry-' + entry + '.mjs');
  writeFileSync(probe, "export { " + name + " } from 'cipherlet/" + entry + "';\n");
  esmAPI[name] = (await import(pathToFileURL(probe)))[name];
  assert.equal(typeof cjsAPI[name], 'function');
  assert.equal(typeof esmAPI[name], 'function');
  assert.notEqual(cjsAPI[name], esmAPI[name], 'Independent ESM implementation: ' + name);
}
// Exercise the installed direction-specific entries in both module formats.
const scopedProbe = join(scratch, 'scoped-entries.mjs');
writeFileSync(scopedProbe, "export * from 'cipherlet/aes-wasm-session';\nexport * from 'cipherlet/chacha20-wasm-xor';\nexport * from 'cipherlet/xchacha20-wasm-xor';\n");
const scopedESM = await import(pathToFileURL(scopedProbe));
const scopedCJS = { ...require('cipherlet/aes-wasm-session'), ...require('cipherlet/chacha20-wasm-xor'),
  ...require('cipherlet/xchacha20-wasm-xor') };
// Keep fixture backend labels in the test harness; production APIs require imports.
function fixtureAPI(api) {
  const result = { prepareModules: api.prepareModules };
  const families = { createAES: 'aes', createAESXTS: 'aes', createChaCha20: 'chacha',
    createXChaCha20: 'chacha', createSalsa20: 'salsa', createXSalsa20: 'salsa' };
  for (const [factory, family] of Object.entries(families)) if (api[factory]) {
    result[factory] = (key, options) => api[factory](key, {
      ...options, backend: api[family + (options.backend === 'js' ? 'JS' : 'Wasm')]
    });
  }
  return result;
}
const library = fixtureAPI(cjsAPI), esm = fixtureAPI(esmAPI);
for (const [entry, { factory, family }] of Object.entries(algorithmEntries)) for (const backend of ['js', 'wasm']) {
  const backendName = family + (backend === 'js' ? 'JS' : 'Wasm');
  const cache = JSON.parse(execFileSync(process.execPath, ['-e',
    "const api = require('cipherlet/" + entry + "');\n" +
    "const backend = require('cipherlet/" + family + '-' + backend + "')." + backendName + ";\n" +
    "if (typeof backend !== 'function') throw new Error('backend export');\n" +
    'console.log(JSON.stringify(Object.keys(require.cache)));'], { cwd: scratch, encoding: 'utf8' }));
  const allowed = new Set(entryCode(entry, backend));
  // buffer and mode helpers are lazy in CJS; imports may load less, never more.
  for (const file of cache) assert(file.startsWith(join(installed, 'dist/cjs') + sep) &&
    allowed.has(file.split(sep).pop().replace(/\.js$/, '')), 'CJS loads only the selected backend: ' + file);
  const key = new Uint8Array(entry === 'aes-xts' ? 64 : 32);
  key[0] = 1;
  assert.throws(() => cjsAPI[factory](key, {}), /backend required/);
}
assert.throws(() => require('cipherlet'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
assert.throws(() => require('cipherlet/dist/cjs/base64.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
assert.throws(() => require('cipherlet/manifest.json'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
assert.throws(() => require('cipherlet/browser/cipherlet.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
assert.equal(require('cipherlet/package.json').version, metadata.version);

const moduleNames = ['aes', 'inverse', 'ctr', 'ghash', 'aes-ctr', 'aes-gcm', 'aes-inverse', 'chacha', 'salsa',
  'aes-xts-forward', 'aes-xts-decrypt',
  'ctr-simd', 'aes-ctr-simd', 'aes-gcm-simd', 'forward-simd', 'inverse-simd', 'chacha-simd', 'salsa-simd'];
const importProbe = "import { createRequire } from 'node:module';\n" +
  "const require = createRequire(import.meta.url);\n" +
  "Object.defineProperty(globalThis, 'WebAssembly', { get() { throw new Error('Wasm accessed during import'); } });\n" +
  'for (const entry of ' + JSON.stringify(Object.keys(publicEntries)) + ") {\n" +
  "  await import('cipherlet/' + entry);\n" +
  "  if (Object.keys(require.cache).length) throw new Error('ESM loaded CommonJS');\n}\n" +
  'for (const entry of ' + JSON.stringify(Object.keys(publicEntries)) + ") require('cipherlet/' + entry);\n" +
  'for (const name of ' + JSON.stringify(moduleNames) + ") {\n" +
  "  require('cipherlet/bytes/' + name);\n  await import('cipherlet/bytes/' + name);\n}\n";
writeFileSync(join(scratch, 'import-probe.mjs'), importProbe);
execFileSync(process.execPath, ['import-probe.mjs'], { cwd: scratch, stdio: 'inherit' });
for (const file of ['dist/cjs/aes-js.js', 'dist/esm/aes-js.mjs']) {
  assert(/['"]use asm['"]/.test(readFileSync(join(installed, file), 'utf8')), 'Shipped asm.js directive: ' + file);
}
for (const file of readdirSync(join(root, 'src')).filter(file => file.endsWith('.js'))) {
  const source = readFileSync(join(root, 'src', file), 'utf8');
  assert.equal(readFileSync(join(installed, 'dist/cjs', file), 'utf8'), source, 'Package uses the actual source module');
  assert(!/^exports\.\w+ = require\(/m.test(source), 'No forwarding-only source entries');
}
const field = name => name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
const modules = {};
const decoderContext = { Uint8Array, module: { exports: {} } };
vm.runInNewContext(readFileSync(join(installed, 'dist/cjs/base64.js'), 'utf8'), decoderContext);
const decode = decoderContext.module.exports;
let nativeDecodes = 0;
const nativeDecoderContext = { Uint8Array, module: { exports: {} }, atob(text) {
  nativeDecodes++;
  return Buffer.from(text, 'base64').toString('latin1');
} };
vm.runInNewContext(readFileSync(join(installed, 'dist/cjs/base64.js'), 'utf8'), nativeDecoderContext);
const nativeDecode = nativeDecoderContext.module.exports;
for (let length = 0; length <= 257; length++) {
  const fixture = Uint8Array.from({ length }, (_, index) => index * 37 + length);
  const encoded = Buffer.from(fixture).toString('base64');
  assert.deepEqual(decode(encoded, length), fixture);
  assert.deepEqual(nativeDecode(encoded, length), fixture);
}
assert.equal(nativeDecodes, 258, 'Native decoding is used when available');
for (const name of moduleNames) {
  const raw = readFileSync(require.resolve('cipherlet/wasm/' + name + '.wasm'));
  assert(raw.length <= 4096 && WebAssembly.validate(raw));
  assert.deepEqual(WebAssembly.Module.customSections(new WebAssembly.Module(raw), 'producers'), []);
  const bytes = require('cipherlet/bytes/' + name);
  assert(bytes instanceof Uint8Array && !Buffer.isBuffer(bytes));
  assert.equal(require('cipherlet/bytes/' + name), bytes);
  assert.deepEqual(Buffer.from(bytes), raw);
  assert.deepEqual(raw, readFileSync(join(build, name + '.wasm')));
  const probe = join(scratch, name + '.mjs');
  writeFileSync(probe, "export { default } from 'cipherlet/bytes/" + name + "';\n");
  const esmBytes = (await import(pathToFileURL(probe))).default;
  assert.notEqual(esmBytes, bytes, 'Independent format payload: ' + name);
  assert.deepEqual(esmBytes, bytes);
  assert.equal((await import(pathToFileURL(probe))).default, esmBytes, 'Decoded once per entry');
  const sandbox = { Uint8Array, module: { exports: {} }, require: request => {
    assert.equal(request, '../base64.js');
    return decode;
  } };
  vm.runInNewContext(readFileSync(join(installed, 'dist/cjs/bytes', name + '.js'), 'utf8'), sandbox);
  assert.deepEqual(Buffer.from(sandbox.module.exports), raw);
  modules[field(name)] = bytes;
}
assert(!Object.keys(require.cache).some(file => file.endsWith(sep + 'base64.js') && !file.startsWith(installed)));
const prepared = library.prepareModules(modules);
assert.equal(library.prepareModules(prepared).chacha, prepared.chacha);
const crossPrepared = esm.prepareModules(prepared);
assert.equal(crossPrepared.chacha, prepared.chacha, 'Prepared handles cross module formats');
const crossKey = new Uint8Array(32), crossNonce = new Uint8Array(12), crossInput = new Uint8Array(33);
const crossOutput = new Uint8Array(49), crossContext = cjsAPI.createChaCha20(crossKey, {
  backend: cjsAPI.chachaWasm, modules: { chacha: crossPrepared.chacha }
});
const crossLength = crossContext.encrypt(crossNonce, crossInput, crossOutput);
const crossCipher = createCipheriv('chacha20-poly1305', crossKey, crossNonce, { authTagLength: 16 });
const crossExpected = Buffer.concat([crossCipher.update(crossInput), crossCipher.final(), crossCipher.getAuthTag()]);
assert.deepEqual(Buffer.from(crossOutput.subarray(0, crossLength)), crossExpected,
  'CJS consumes an ESM prepared module');
crossContext.destroy();

// Reuse independent cipher vectors and the caller-owned instance checks.
function choose(rows, windowSize) {
  const sizes = [0, 1, 15, 16, 17, 255, 256, 257, windowSize + 1, 65537];
  const selected = rows.filter(row => sizes.includes(row.input.length));
  assert(selected.some(row => row.input.length === windowSize + 1), 'Missing vector across the ' + windowSize + '-byte window');
  return selected;
}
const vectors = {
  chacha: choose(chachaVectors(), 65280), xchacha: choose(chachaVectors(true), 65280),
  salsa: choose(salsaVectors(), 65024), aesModes: choose(aesModeVectors(), 53248), aes: []
};
for (const keyLength of [16, 24, 32]) for (const mode of ['ctr', 'cbc', 'gcm']) {
  const key = new Uint8Array(keyLength), iv = new Uint8Array(mode === 'gcm' ? 12 : 16);
  const input = Uint8Array.from({ length: 257 }, (_, i) => i);
  const cipher = createCipheriv('aes-' + keyLength * 8 + '-' + mode, key, iv);
  const chunks = [cipher.update(input), cipher.final()];
  if (mode === 'gcm') chunks.push(cipher.getAuthTag());
  vectors.aes.push({ key: [...key], iv: [...iv], mode, input: [...input], expected: [...Buffer.concat(chunks)] });
}
function checkAES(library, modules, rows, selected = ['js', 'wasm']) {
  let checks = 0;
  for (const backend of selected) for (const row of rows) {
    const context = library.createAES(new Uint8Array(row.key), { backend, modules });
    const output = new Uint8Array(row.expected.length), plain = new Uint8Array(row.expected.length);
    const iv = new Uint8Array(row.iv), input = new Uint8Array(row.input);
    if (row.mode === 'ctr') context.ctr(iv, input, output);
    else context[row.mode + 'Encrypt'](iv, input, output);
    if (!output.every((value, index) => value === row.expected[index])) throw new Error('AES package ciphertext');
    const length = row.mode === 'ctr' ? context.ctr(iv, output, plain) : context[row.mode + 'Decrypt'](iv, output, plain);
    if (length !== input.length || !input.every((value, index) => value === plain[index])) throw new Error('AES package plaintext');
    context.destroy();
    checks += 2;
  }
  return checks;
}
// Use the same installed-package checks in Node (both formats) and the browser.
function checkScoped(api, bytes, vectors) {
  let checks = 0;
  for (const row of vectors.aesModes.filter(v => v.mode === 'ccm' && v.input.length === 17 &&
    v.nonce.length === 12 && v.tagLength === 128)) {
    const key = Uint8Array.from(row.key), nonce = Uint8Array.from(row.nonce);
    const input = Uint8Array.from(row.input), aad = Uint8Array.from(row.aad);
    const expected = Uint8Array.from(row.cipher), output = new Uint8Array(expected.length);
    for (const modules of [
      { aes: bytes.aes, ctr: bytes.aesCtr },
      { aes: bytes.aes, ctr: bytes.aesCtr, ctrSimd: bytes.aesCtrSimd },
      { aes: bytes.aes, ctr: bytes.ctr, ctrSimd: bytes.ctrSimd }
    ]) {
      const cipher = api.createAESCipher('ccm', key, { modules });
      if (cipher.simd !== !!modules.ctrSimd || cipher.encrypt(nonce, input, output, aad, row.tagLength) !== expected.length ||
        !output.every((value, index) => value === expected[index])) throw new Error('AES plus CTR CCM ciphertext');
      cipher.destroy();
      const decipher = api.createAESDecipher('ccm', key, { modules });
      const plain = new Uint8Array(input.length);
      if (decipher.decrypt(nonce, expected, plain, aad, row.tagLength) !== input.length ||
        !plain.every((value, index) => value === input[index])) throw new Error('AES plus CTR CCM plaintext');
      decipher.destroy();
      checks += 2;
    }
  }
  for (const row of vectors.aesModes.filter(v => v.mode === 'xts' && v.input.length === 17)) {
    for (const variant of [
      { direction: 'encrypt', field: 'aesXtsForward' },
      { direction: 'decrypt', field: 'aesXtsDecrypt' }
    ]) {
      const encrypting = variant.direction === 'encrypt';
      const input = Uint8Array.from(encrypting ? row.input : row.cipher);
      const expected = Uint8Array.from(encrypting ? row.cipher : row.input);
      const open = encrypting ? api.createAESCipher : api.createAESDecipher;
      const context = open('xts', Uint8Array.from(row.key), {
        modules: { kernel: bytes[variant.field] }, capacity: 65536
      });
      const output = new Uint8Array(input.length);
      if (context.simd || context[variant.direction](
        Uint8Array.from(row.nonce), input, output) !== expected.length ||
        !output.every((value, index) => value === expected[index]))
        throw new Error('Standalone XTS ' + variant.field);
      context.destroy(); checks++;
    }
  }
  for (const row of vectors.aes) {
    const mode = row.mode, key = Uint8Array.from(row.key), iv = Uint8Array.from(row.iv);
    const input = Uint8Array.from(row.input), output = new Uint8Array(row.expected.length);
    const modules = { aes: bytes.aes };
    if (mode !== 'cbc') modules.ctr = bytes.ctr;
    if (mode === 'gcm') modules.ghash = bytes.ghash;
    const cipher = api.createAESCipher(mode, key, { modules });
    if (cipher.encrypt(iv, input, output) !== row.expected.length ||
      !output.every((v, i) => v === row.expected[i])) throw new Error('Directional AES ciphertext');
    cipher.destroy();
    if (mode === 'cbc') modules.inverse = bytes.inverse;
    const decipher = api.createAESDecipher(mode, key, { modules });
    if (decipher.decrypt(iv, output, output) !== input.length ||
      !input.every((v, i) => v === output[i])) throw new Error('Directional AES plaintext');
    decipher.destroy();
    const encryptKernel = mode === 'ctr' ? bytes.aesCtr : mode === 'gcm' ? bytes.aesGcm : bytes.aes;
    const decryptKernel = mode === 'ctr' ? bytes.aesCtr : mode === 'gcm' ? bytes.aesGcm : bytes.aesInverse;
    const singleCipher = api.createAESCipher(mode, key, { modules: { kernel: encryptKernel } });
    const singleOutput = new Uint8Array(row.expected.length);
    if (singleCipher.encrypt(iv, input, singleOutput) !== row.expected.length ||
      !singleOutput.every((v, i) => v === row.expected[i])) throw new Error('Single-kernel AES ciphertext');
    singleCipher.destroy();
    const singleDecipher = api.createAESDecipher(mode, key, { modules: { kernel: decryptKernel } });
    const singlePlain = new Uint8Array(row.expected.length);
    if (singleDecipher.decrypt(iv, singleOutput, singlePlain) !== input.length ||
      !input.every((v, i) => v === singlePlain[i])) throw new Error('Single-kernel AES plaintext');
    singleDecipher.destroy();
    if (mode === 'cbc') {
      const accelerated = api.createAESDecipher('cbc', key, {
        modules: { kernel: bytes.aesInverse, kernelSimd: bytes.inverseSimd }
      });
      singlePlain.fill(73);
      if (!accelerated.simd || accelerated.decrypt(iv, singleOutput, singlePlain) !== input.length ||
        !input.every((v, i) => v === singlePlain[i])) throw new Error('SIMD CBC plaintext');
      accelerated.destroy();
      checks++;
    }
    if (mode === 'ctr') {
      const exactCtrModules = { kernel: bytes.aesCtr, kernelSimd: bytes.aesCtrSimd };
      const simdCipher = api.createAESCipher(mode, key, { modules: exactCtrModules });
      const simdOutput = new Uint8Array(row.expected.length);
      if (simdCipher.simd !== true || simdCipher.encrypt(iv, input, simdOutput) !== row.expected.length ||
        !simdOutput.every((v, i) => v === row.expected[i])) throw new Error('Standalone SIMD CTR ciphertext');
      simdCipher.destroy();
      const simdDecipher = api.createAESDecipher(mode, key, { modules: exactCtrModules });
      const simdPlain = new Uint8Array(row.expected.length);
      if (simdDecipher.simd !== true || simdDecipher.decrypt(iv, simdOutput, simdPlain) !== input.length ||
        !input.every((v, i) => v === simdPlain[i])) throw new Error('Standalone SIMD CTR plaintext');
      simdDecipher.destroy();
      checks += 2;
    }
    checks += 4;
  }
  for (const row of vectors.aes.filter(v => v.mode === 'gcm')) {
    const key = Uint8Array.from(row.key), iv = Uint8Array.from(row.iv);
    const input = Uint8Array.from(row.input), expected = Uint8Array.from(row.expected);
    const output = new Uint8Array(expected.length);
    const exactGcmModules = { kernel: bytes.aesGcm, kernelSimd: bytes.aesGcmSimd };
    const cipher = api.createAESCipher('gcm', key, { modules: exactGcmModules });
    if (cipher.simd !== true || cipher.encrypt(iv, input, output) !== expected.length ||
      !output.every((value, index) => value === expected[index])) throw new Error('Standalone SIMD GCM ciphertext');
    cipher.destroy();
    const decipher = api.createAESDecipher('gcm', key, { modules: exactGcmModules });
    const plain = new Uint8Array(input.length);
    if (decipher.simd !== true || decipher.decrypt(iv, expected, plain) !== input.length ||
      !plain.every((value, index) => value === input[index])) throw new Error('Standalone SIMD GCM plaintext');
    const tampered = Uint8Array.from(expected); tampered[tampered.length - 1] ^= 1;
    plain.fill(73);
    if (decipher.decrypt(iv, tampered, plain) !== -1 || !plain.every(value => value === 73))
      throw new Error('Single-module SIMD GCM authentication');
    decipher.destroy(); checks += 2;
  }
  for (const row of vectors.chacha.filter(v => v.xor)) {
    for (const field of ['chacha', 'chachaSimd']) {
      if (!bytes[field] || !WebAssembly.validate(bytes[field])) continue;
      const input = Uint8Array.from(row.input), output = new Uint8Array(input.length);
      const selected = field === 'chacha' ? { chacha: bytes.chacha } : bytes;
      const ctx = api.createChaCha20Xor(Uint8Array.from(row.key), {
        modules: selected, capacity: Math.max(16, input.length)
      });
      if (ctx.xor(Uint8Array.from(row.nonce), input, output, row.counter) !== input.length ||
        !output.every((v, i) => v === row.xor[i])) throw new Error('One-file ChaCha20 XOR');
      ctx.destroy(); checks++;
    }
  }
  for (const row of vectors.xchacha.filter(v => v.xor)) {
    for (const field of ['chacha', 'chachaSimd']) {
      if (!bytes[field] || !WebAssembly.validate(bytes[field])) continue;
      const input = Uint8Array.from(row.input), output = new Uint8Array(input.length);
      const selected = field === 'chacha' ? { chacha: bytes.chacha } : bytes;
      const ctx = api.createXChaCha20Xor(Uint8Array.from(row.key), {
        modules: selected, capacity: Math.max(16, input.length)
      });
      if (ctx.xor(Uint8Array.from(row.nonce), input, output, row.counter) !== input.length ||
        !output.every((v, i) => v === row.xor[i])) throw new Error('One-file XChaCha20 XOR');
      ctx.destroy(); checks++;
    }
  }
  return checks;
}
function checkAlgorithm(entry, api, modules, vectors, backend) {
  api = fixtureAPI(api);
  const variants = backend === 'js' ? ['js'] : ['scalar'];
  if (entry === 'aes') return checkAES(api, modules, vectors.aes, [backend]) +
    checkAESModes(api, modules, vectors.aesModes.filter(row => row.mode !== 'xts'), variants);
  if (entry === 'aes-xts') return checkAESModes(api, modules, vectors.aesModes.filter(row => row.mode === 'xts'), [backend]);
  if (entry === 'chacha20') return checkChaCha(api, modules, vectors.chacha, false, variants);
  if (entry === 'xchacha20') return checkChaCha(api, modules, vectors.xchacha, true, variants);
  if (entry === 'salsa20') return checkSalsa(api, modules, vectors.salsa.filter(row => !row.extended), variants);
  return checkSalsa(api, modules, vectors.salsa.filter(row => row.extended), variants);
}
const nodeChecks = { scopedCJS: checkScoped(scopedCJS, modules, vectors), scopedESM: checkScoped(scopedESM, modules, vectors) };
const ownedMemory = new WebAssembly.Memory({ initial: 2, maximum: 2 });
const ownedInstances = {};
for (const name of ['aes', 'inverse', 'ctr', 'ghash'])
  ownedInstances[name] = new WebAssembly.Instance(new WebAssembly.Module(modules[name]), { e: { m: ownedMemory } });
const ownedVector = vectors.aes.find(row => row.mode === 'gcm');
for (const [format, api] of Object.entries({ cjs: library, esm })) {
  const compiled = api.prepareModules(modules);
  nodeChecks[format] = checkAES(api, compiled, vectors.aes) +
    checkChaCha(api, compiled, vectors.chacha) + checkChaCha(api, compiled, vectors.xchacha, true) +
    checkSalsa(api, compiled, vectors.salsa) + checkAESModes(api, compiled, vectors.aesModes);
  const ctx = api.createAES(new Uint8Array(ownedVector.key), { backend: 'wasm', instances: ownedInstances });
  const output = new Uint8Array(ownedVector.expected.length);
  try {
    ctx.gcmEncrypt(new Uint8Array(ownedVector.iv), new Uint8Array(ownedVector.input), output);
    assert.deepEqual([...output], ownedVector.expected, format + ' uses caller-owned instances');
  } finally {
    ctx.destroy();
  }
  assert(new Uint8Array(ownedMemory.buffer).every(byte => byte === 0));
  nodeChecks[format]++;
}
console.log('Installed independent Node builds:', nodeChecks);

const typeBody = readFileSync(join(root, 'test/types.ts'), 'utf8').replace(/'\.\.\/src\/([^']+)\.js'/g, "'cipherlet/$1'");
writeFileSync(join(scratch, 'types.mts'), typeBody + "\nimport chachaBytes from 'cipherlet/bytes/chacha';\nprepareModules({ chacha: chachaBytes });\n");
writeFileSync(join(scratch, 'types.cts'), typeBody + "\nimport chachaBytes = require('cipherlet/bytes/chacha');\nprepareModules({ chacha: chachaBytes });\n");
writeFileSync(join(scratch, 'mixed.mts'), "import { prepareModules } from 'cipherlet/prepare';\n" +
  "import cjs = require('cipherlet/chacha20');\nimport wasm = require('cipherlet/chacha-wasm');\n" +
  "import chacha from 'cipherlet/bytes/chacha';\n" +
  "cjs.createChaCha20(new Uint8Array(32), { backend: wasm.chachaWasm, modules: { chacha } });\n" +
  "cjs.createChaCha20(new Uint8Array(32), { backend: wasm.chachaWasm, modules: prepareModules({ chacha }) });\n");
const tsc = args => execFileSync(process.execPath, [resolve(process.env.TSC), '--noEmit', '--strict', '--target', 'es5',
  '--lib', 'es5,es2015.core,dom', ...args], { cwd: scratch, stdio: 'inherit' });
tsc(['--module', 'nodenext', '--moduleResolution', 'nodenext', 'types.mts', 'types.cts', 'mixed.mts']);
tsc(['--module', 'esnext', '--moduleResolution', 'bundler', 'types.mts']);
writeFileSync(join(scratch, 'legacy.ts'), typeBody);
tsc(['--module', 'commonjs', '--moduleResolution', 'node', 'legacy.ts']);

const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
const treeShaking = await checkTreeShaking(esbuild, scratch);
console.log('Tree shaking:', Object.fromEntries(Object.entries(treeShaking).map(([name, sizes]) => [name, sizes.withWasmBytes])));

const browserHelpers = [fixtureAPI, checkAES, checkChaCha, checkSalsa, checkAESModes, checkAlgorithm, checkScoped]
  .map(fn => 'window.' + fn.name + ' = ' + fn.toString() + ';').join('\n') +
  "\nwindow.evalBlocked = false;\ntry { eval('1'); } catch (error) { window.evalBlocked = error instanceof EvalError; }\n";
const browserImports = "import { createAESCipher, createAESDecipher } from '/dist/esm/aes-wasm-session.mjs';\n" +
  "import { createChaCha20Xor } from '/dist/esm/chacha20-wasm-xor.mjs';\n" +
  "import { createXChaCha20Xor as createXChaCha20XorScoped } from '/dist/esm/xchacha20-wasm-xor.mjs';\n" +
  "window.scopedAPI = { createAESCipher, createAESDecipher, createChaCha20Xor, createXChaCha20Xor: createXChaCha20XorScoped };\n" +
  Object.entries(publicEntries).map(([entry, name]) =>
  "import { " + name + " } from '/dist/esm/" + entry + ".mjs';\n").join('') +
  moduleNames.map(name => "import " + field(name) + " from '/dist/esm/bytes/" + name + ".mjs';").join('\n') +
  '\nwindow.packageAPI = fixtureAPI({' + Object.values(publicEntries).join(',') + '});\nwindow.packageBytes = {' + moduleNames.map(field).join(',') + '};\n';
writeFileSync(join(scratch, 'browser-entry.mjs'), browserImports);
writeFileSync(join(scratch, 'browser-chacha.mjs'), "import { createChaCha20 } from '/dist/esm/chacha20.mjs';\n" +
  "import { chachaWasm } from '/dist/esm/chacha-wasm.mjs';\n" +
  "import chacha from '/dist/esm/bytes/chacha.mjs';\nimport chachaSimd from '/dist/esm/bytes/chacha-simd.mjs';\n" +
  'window.packageAPI = fixtureAPI({ createChaCha20, chachaWasm });\nwindow.packageBytes = { chacha, chachaSimd };\n');
writeFileSync(join(scratch, 'browser-js.mjs'), "import { createAES } from '/dist/esm/aes.mjs';\n" +
  "import { aesJS } from '/dist/esm/aes-js.mjs';\n" +
  'window.packageAPI = fixtureAPI({ createAES, aesJS });\nwindow.packageBytes = {};\n');
const server = createServer((request, response) => {
  const url = new URL(request.url, 'http://localhost');
  const page = ['/allowed', '/blocked', '/chacha-only'].includes(url.pathname);
  response.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'" +
    (url.pathname === '/blocked' ? '' : " 'wasm-unsafe-eval'") + "; connect-src 'self'");
  if (page) {
    response.setHeader('Content-Type', 'text/html');
    const entry = url.pathname === '/blocked' ? 'js' : url.pathname === '/chacha-only' ? 'chacha' : 'all';
    response.end('<!doctype html><script src="/helpers.js"></script><script type="module" src="/entry-' + entry + '.mjs"></script>');
    return;
  }
  if (url.pathname === '/helpers.js') {
    response.setHeader('Content-Type', 'text/javascript');
    response.end(browserHelpers);
    return;
  }
  const special = { '/entry-all.mjs': 'browser-entry.mjs', '/entry-chacha.mjs': 'browser-chacha.mjs', '/entry-js.mjs': 'browser-js.mjs',
    ...Object.fromEntries(Object.keys(treeShaking).map(entry => ['/bundle-' + entry + '.mjs', 'bundle-' + entry + '.mjs'])) };
  const target = special[url.pathname] ? join(scratch, special[url.pathname]) : resolve(installed, '.' + url.pathname);
  if ((!special[url.pathname] && !target.startsWith(installed + sep)) || !existsSync(target)) {
    response.writeHead(404); response.end(); return;
  }
  response.setHeader('Content-Type', target.endsWith('.wasm') ? 'application/wasm' : 'text/javascript');
  response.end(readFileSync(target));
});
await new Promise(done => server.listen(0, '127.0.0.1', done));
let browser;
const browserChecks = {};
try {
  browser = await launchBrowser(join(scratch, 'browser'));
  for (const policy of ['allowed', 'blocked', 'chacha-only']) {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const requests = [];
    page.on('request', request => requests.push(new URL(request.url()).pathname));
    const requestFailures = [];
    page.on('requestfailed', request => requestFailures.push(request.url() + ': ' + request.failure()?.errorText));
    await page.goto('http://127.0.0.1:' + server.address().port + '/' + policy);
    try {
      await page.waitForFunction(() => !!window.packageAPI);
    } catch (error) {
      throw new Error(error.message + '; page errors: ' + errors.join(' | ') +
        '; failed requests: ' + requestFailures.join(' | ') + '; requests: ' + requests.join(', '));
    }
    assert.deepEqual(errors, []);
    browserChecks[policy] = await page.evaluate(async ({ policy, serialized, names, entries }) => {
      const vectors = JSON.parse(serialized);
      const api = window.packageAPI;
      const bytes = window.packageBytes;
      if (policy !== 'blocked') {
        for (const name of names) {
          const field = name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
          const raw = new Uint8Array(await (await fetch('/wasm/' + name + '.wasm')).arrayBuffer());
          if (!(bytes[field] instanceof Uint8Array) || raw.length !== bytes[field].length ||
            !raw.every((value, index) => value === bytes[field][index])) throw new Error('Browser byte mismatch');
        }
      }
      if (policy === 'blocked') {
        let rejected = false;
        try { new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])); } catch (error) { rejected = error instanceof WebAssembly.CompileError; }
        if (!rejected) throw new Error('CSP did not block Wasm compilation');
        return window.checkAES(api, bytes, vectors.aes, ['js']);
      }
      if (policy === 'chacha-only') return window.checkChaCha(api, bytes, vectors.chacha, false, ['scalar', 'simd']);
      if (!window.evalBlocked) throw new Error('JavaScript eval must remain blocked');
      let bundleChecks = 0;
      for (const entry of entries) {
        const bundled = await import('/bundle-' + entry + '.mjs');
        const backend = entry.endsWith('-wasm') ? 'wasm' : 'js';
        bundleChecks += window.checkAlgorithm(entry.slice(0, -(backend.length + 1)), bundled, bundled.modules, vectors, backend);
      }
      const prepared = api.prepareModules(bytes);
      return { scoped: window.checkScoped(window.scopedAPI, bytes, vectors), bundles: bundleChecks, direct: window.checkAES(api, prepared, vectors.aes) +
        window.checkChaCha(api, prepared, vectors.chacha) + window.checkChaCha(api, prepared, vectors.xchacha, true) +
        window.checkSalsa(api, prepared, vectors.salsa) + window.checkAESModes(api, prepared, vectors.aesModes) };
    }, { policy, serialized: JSON.stringify(vectors), names: policy === 'chacha-only' ? ['chacha', 'chacha-simd'] : moduleNames,
      entries: Object.keys(treeShaking) });
    assert.deepEqual(errors, []);
    if (policy === 'blocked') assert(!requests.some(path => /\/bytes\/|\.wasm$|-wasm\.|\/prepare\./.test(path)), 'JS execution loads no Wasm code or binaries');
    if (policy === 'chacha-only') assert(!requests.some(path => /aes|salsa|-js\.|\/index\.|\/cjs\//.test(path)),
      'Direct browser entry loads no unrelated algorithms');
    await page.close();
  }
} finally {
  if (browser) await browser.close();
  await new Promise(done => server.close(done));
}
const report = { tarball: tarball.split(sep).pop(), sha256: createHash('sha256').update(readFileSync(tarball)).digest('hex'),
  files: inventory.length, nodeChecks, browserChecks, types: ['nodenext', 'bundler', 'legacy'],
  byteEquality: moduleNames.length, treeShaking };
writeFileSync(join(scratch, 'result.json'), JSON.stringify(report, null, 2) + '\n');
console.log('Installed package validated:', report);
console.log('Report:', join(scratch, 'result.json'));
