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
import { algorithmEntries, checkTreeShaking } from './package-tree-shaking.mjs';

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
assert(!inventory.some(file => file.startsWith('dist/node/')), 'No CommonJS-backed ESM facade');
const acorn = await import(pathToFileURL(resolve(process.env.ACORN)));
const localDirectories = [root, build, ...['ACORN', 'ESBUILD', 'TSC', 'TERSER', 'PLAYWRIGHT', 'CHROMIUM', 'BROWSER_EXECUTABLE']
  .filter(name => process.env[name]).map(name => dirname(resolve(process.env[name])))];
for (const file of inventory) {
  assert(/^(?:dist\/|wasm\/[^/]+\.wasm$|licenses\/|README\.md$|LICENSE$|NOTICE$|package\.json$|bench\/(?:README|experiments)\.md$)/.test(file), file);
  assert(!/(?:manifest|sizes|toolchain)\.json$|\.(?:map|log|wat)$/.test(file), file);
  const bytes = readFileSync(join(installed, file));
  assert(!/\/mnt\/|\/home\/|\/Users\/|sourceMappingURL|sourceURL=/.test(bytes.toString()), file);
  for (const directory of localDirectories) assert(!bytes.includes(directory), 'Local path in ' + file);
  if (/\.(?:mjs|js)$/.test(file)) {
    acorn.parse(bytes.toString(), { ecmaVersion: file.endsWith('.mjs') ? 2015 : 5,
      sourceType: file.endsWith('.mjs') ? 'module' : 'script' });
    if (file.endsWith('.mjs')) assert(!/require\s*\(|module\.exports|\bexports\.|\/cjs\//.test(bytes.toString()), file);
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
const require = createRequire(join(scratch, 'consumer.cjs'));
const library = require('crypto-4k');
const esmProbe = join(scratch, 'consumer.mjs');
writeFileSync(esmProbe, "export * from 'crypto-4k';\n");
const esm = await import(pathToFileURL(esmProbe));
assert.deepEqual(Object.keys(esm).sort(), Object.keys(library).sort());
for (const name of Object.keys(library)) assert.notEqual(esm[name], library[name], 'Independent ESM implementation: ' + name);
for (const [entry, { factory, code }] of Object.entries(algorithmEntries)) {
  assert.equal(require('crypto-4k/' + entry)[factory], library[factory]);
  const probe = join(scratch, 'entry-' + entry + '.mjs');
  writeFileSync(probe, "export * from 'crypto-4k/" + entry + "';\n");
  assert.equal((await import(pathToFileURL(probe)))[factory], esm[factory]);
  const cache = JSON.parse(execFileSync(process.execPath, ['-e',
    "const api = require('crypto-4k/" + entry + "');\n" +
    (entry === 'prepare' ? '' : "const key = new Uint8Array(" + (entry === 'aes-xts' ? 64 : 32) + "); key[0] = 1;\n" +
      'api.' + factory + "(key, { backend: 'js' }).destroy();\n") +
    'console.log(JSON.stringify(Object.keys(require.cache)));'], { cwd: scratch, encoding: 'utf8' }));
  const allowed = new Set([entry, 'wasm', ...(entry === 'prepare' ? [] : ['buffer']), ...code]);
  for (const file of cache) assert(file.startsWith(join(installed, 'dist/cjs') + sep) &&
    allowed.has(file.split(sep).pop().replace(/\.js$/, '')), 'CJS subpath loads only its algorithm: ' + file);
}
assert.throws(() => require('crypto-4k/dist/cjs/base64.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
assert.throws(() => require('crypto-4k/manifest.json'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
assert.throws(() => require('crypto-4k/browser/crypto4k.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
assert.equal(require('crypto-4k/package.json').version, metadata.version);

const moduleNames = ['aes', 'inverse', 'ctr', 'ghash', 'chacha', 'salsa',
  'ctr-simd', 'forward-simd', 'inverse-simd', 'chacha-simd', 'salsa-simd'];
const importProbe = "import { createRequire } from 'node:module';\n" +
  "const require = createRequire(import.meta.url);\n" +
  "Object.defineProperty(globalThis, 'WebAssembly', { get() { throw new Error('Wasm accessed during import'); } });\n" +
  "await import('crypto-4k');\n" +
  "if (Object.keys(require.cache).length) throw new Error('ESM loaded CommonJS');\nrequire('crypto-4k');\n" +
  'for (const name of ' + JSON.stringify(moduleNames) + ") {\n" +
  "  require('crypto-4k/bytes/' + name);\n  await import('crypto-4k/bytes/' + name);\n}\n";
writeFileSync(join(scratch, 'import-probe.mjs'), importProbe);
execFileSync(process.execPath, ['import-probe.mjs'], { cwd: scratch, stdio: 'inherit' });
for (const file of ['dist/cjs/js.js', 'dist/esm/js.mjs', 'dist/browser/crypto4k.js']) {
  assert(/['"]use asm['"]/.test(readFileSync(join(installed, file), 'utf8')), 'Shipped asm.js directive: ' + file);
}
const field = name => name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
const modules = {};
const decoderContext = { Uint8Array, module: { exports: {} } };
vm.runInNewContext(readFileSync(join(installed, 'dist/cjs/base64.js'), 'utf8'), decoderContext);
const decode = decoderContext.module.exports;
for (let length = 0; length < 20; length++) {
  const fixture = Uint8Array.from({ length }, (_, index) => index * 37 + length);
  assert.deepEqual(decode(Buffer.from(fixture).toString('base64'), length), fixture);
}
for (const name of moduleNames) {
  const raw = readFileSync(require.resolve('crypto-4k/wasm/' + name + '.wasm'));
  assert(raw.length <= 4096 && WebAssembly.validate(raw));
  assert.deepEqual(WebAssembly.Module.customSections(new WebAssembly.Module(raw), 'producers'), []);
  const bytes = require('crypto-4k/bytes/' + name);
  assert(bytes instanceof Uint8Array && !Buffer.isBuffer(bytes));
  assert.equal(require('crypto-4k/bytes/' + name), bytes);
  assert.deepEqual(Buffer.from(bytes), raw);
  assert.deepEqual(raw, readFileSync(join(build, name + '.wasm')));
  const probe = join(scratch, name + '.mjs');
  writeFileSync(probe, "export { default } from 'crypto-4k/bytes/" + name + "';\n");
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
assert.throws(() => esm.prepareModules(prepared), /size/, 'Prepared handles stay with their module format');

// Reuse independent cipher vectors and the existing shared API assertions.
const choose = rows => rows.filter(row => [0, 1, 15, 16, 17, 255, 256, 257, 65537].includes(row.input.length));
const vectors = {
  chacha: choose(chachaVectors()), xchacha: choose(chachaVectors(true)),
  salsa: choose(salsaVectors()), aesModes: choose(aesModeVectors()), aes: []
};
for (const keyLength of [16, 24, 32]) for (const mode of ['ctr', 'cbc', 'gcm']) {
  const key = new Uint8Array(keyLength), iv = new Uint8Array(mode === 'gcm' ? 12 : 16);
  const input = Uint8Array.from({ length: 257 }, (_, i) => i);
  const cipher = createCipheriv('aes-' + keyLength * 8 + '-' + mode, key, iv);
  const chunks = [cipher.update(input), cipher.final()];
  if (mode === 'gcm') chunks.push(cipher.getAuthTag());
  vectors.aes.push({ key: [...key], iv: [...iv], mode, input: [...input], expected: [...Buffer.concat(chunks)] });
}
function checkAES(library, modules, rows, allowWasm = true) {
  let checks = 0;
  const selected = allowWasm ? ['js', 'wasm'] : ['js'];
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
function checkAlgorithm(entry, api, modules, vectors) {
  if (entry === 'aes') return checkAES(api, modules, vectors.aes) +
    checkAESModes(api, modules, vectors.aesModes.filter(row => row.mode !== 'xts'));
  if (entry === 'aes-xts') return checkAESModes(api, modules, vectors.aesModes.filter(row => row.mode === 'xts'));
  if (entry === 'chacha20') return checkChaCha(api, modules, vectors.chacha);
  if (entry === 'xchacha20') return checkChaCha(api, modules, vectors.xchacha, true);
  if (entry === 'salsa20') return checkSalsa(api, modules, vectors.salsa.filter(row => !row.extended));
  if (entry === 'xsalsa20') return checkSalsa(api, modules, vectors.salsa.filter(row => row.extended));
  api.prepareModules({});
  return 1;
}
const nodeChecks = {};
for (const [format, api] of Object.entries({ cjs: library, esm })) {
  const compiled = api.prepareModules(modules);
  nodeChecks[format] = checkAES(api, compiled, vectors.aes) +
    checkChaCha(api, compiled, vectors.chacha) + checkChaCha(api, compiled, vectors.xchacha, true) +
    checkSalsa(api, compiled, vectors.salsa) + checkAESModes(api, compiled, vectors.aesModes);
}
console.log('Installed independent Node builds:', nodeChecks);

const typeBody = readFileSync(join(root, 'test/types.ts'), 'utf8').replaceAll('../src/index', 'crypto-4k');
writeFileSync(join(scratch, 'types.mts'), typeBody + "\nimport chachaBytes from 'crypto-4k/bytes/chacha';\nprepareModules({ chacha: chachaBytes });\n");
writeFileSync(join(scratch, 'types.cts'), typeBody + "\nimport chachaBytes = require('crypto-4k/bytes/chacha');\nprepareModules({ chacha: chachaBytes });\n");
writeFileSync(join(scratch, 'mixed.mts'), "import { prepareModules } from 'crypto-4k';\n" +
  "import cjs = require('crypto-4k');\nimport chacha from 'crypto-4k/bytes/chacha';\n" +
  "cjs.createChaCha20(new Uint8Array(32), { modules: { chacha } });\n" +
  "// @ts-expect-error compiled handles belong to their format's runtime\n" +
  "cjs.createChaCha20(new Uint8Array(32), { modules: prepareModules({ chacha }) });\n");
const tsc = args => execFileSync(process.execPath, [resolve(process.env.TSC), '--noEmit', '--strict', '--target', 'es5',
  '--lib', 'es5,es2015.core,dom', ...args], { cwd: scratch, stdio: 'inherit' });
const subpathTypes = Object.entries(algorithmEntries).map(([entry, { factory }]) =>
  'import { ' + factory + " } from 'crypto-4k/" + entry + "';\n" +
  (entry === 'prepare' ? 'prepareModules({});' : factory + '(new Uint8Array(32), { backend: "js" });')).join('\n');
for (const extension of ['mts', 'cts', 'ts']) writeFileSync(join(scratch, 'subpaths.' + extension), subpathTypes);
tsc(['--module', 'nodenext', '--moduleResolution', 'nodenext', 'types.mts', 'types.cts', 'mixed.mts', 'subpaths.mts', 'subpaths.cts']);
tsc(['--module', 'esnext', '--moduleResolution', 'bundler', 'types.mts', 'subpaths.mts']);
writeFileSync(join(scratch, 'legacy.ts'), typeBody);
tsc(['--module', 'commonjs', '--moduleResolution', 'node', 'legacy.ts', 'subpaths.ts']);
writeFileSync(join(scratch, 'classic.ts'), 'crypto4k.createChaCha20(new Uint8Array(32), { backend: "js" });\n');
tsc(['classic.ts', join(installed, 'dist/browser/crypto4k.d.ts')]);

const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
const treeShaking = await checkTreeShaking(esbuild, scratch);
console.log('Tree shaking:', Object.fromEntries(Object.entries(treeShaking).map(([name, sizes]) => [name, sizes.withWasmBytes])));

const browserHelpers = [checkAES, checkChaCha, checkSalsa, checkAESModes, checkAlgorithm]
  .map(fn => 'window.' + fn.name + ' = ' + fn.toString() + ';').join('\n') +
  "\nwindow.evalBlocked = false;\ntry { eval('1'); } catch (error) { window.evalBlocked = error instanceof EvalError; }\n";
const browserImports = "import * as api from '/dist/esm/index.mjs';\n" +
  moduleNames.map(name => "import " + field(name) + " from '/dist/esm/bytes/" + name + ".mjs';").join('\n') +
  '\nwindow.packageAPI = api;\nwindow.packageBytes = {' + moduleNames.map(field).join(',') + '};\n';
writeFileSync(join(scratch, 'browser-entry.mjs'), browserImports);
writeFileSync(join(scratch, 'browser-chacha.mjs'), "import { createChaCha20 } from '/dist/esm/chacha20.mjs';\n" +
  "import chacha from '/dist/esm/bytes/chacha.mjs';\nimport chachaSimd from '/dist/esm/bytes/chacha-simd.mjs';\n" +
  'window.packageAPI = { createChaCha20 };\nwindow.packageBytes = { chacha, chachaSimd };\n');
const server = createServer((request, response) => {
  const url = new URL(request.url, 'http://localhost');
  const page = ['/allowed', '/blocked', '/classic', '/chacha-only'].includes(url.pathname);
  response.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'" +
    (url.pathname === '/blocked' ? '' : " 'wasm-unsafe-eval'") + "; connect-src 'self'");
  if (page) {
    response.setHeader('Content-Type', 'text/html');
    response.end('<!doctype html><script src="/helpers.js"></script>' + (url.pathname === '/classic'
      ? '<script src="/dist/browser/crypto4k.js"></script>'
      : url.pathname === '/chacha-only' ? '<script type="module" src="/entry-chacha.mjs"></script>'
      : '<script type="module" src="/entry.mjs"></script>'));
    return;
  }
  if (url.pathname === '/helpers.js') {
    response.setHeader('Content-Type', 'text/javascript');
    response.end(browserHelpers);
    return;
  }
  const special = { '/entry.mjs': 'browser-entry.mjs', '/entry-chacha.mjs': 'browser-chacha.mjs',
    ...Object.fromEntries(Object.keys(algorithmEntries).map(entry => ['/bundle-' + entry + '.mjs', 'bundle-' + entry + '.mjs'])) };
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
  for (const policy of ['allowed', 'blocked', 'classic', 'chacha-only']) {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const requests = [];
    page.on('request', request => requests.push(new URL(request.url()).pathname));
    await page.goto('http://127.0.0.1:' + server.address().port + '/' + policy);
    await page.waitForFunction(classic => !!(classic ? window.crypto4k : window.packageAPI), policy === 'classic');
    assert.deepEqual(errors, []);
    browserChecks[policy] = await page.evaluate(async ({ policy, serialized, names, entries }) => {
      const vectors = JSON.parse(serialized);
      const api = policy === 'classic' ? window.crypto4k : window.packageAPI;
      const bytes = policy === 'classic' ? {} : window.packageBytes;
      if (policy !== 'classic') {
        for (const name of names) {
          const field = name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase());
          const raw = new Uint8Array(await (await fetch('/wasm/' + name + '.wasm')).arrayBuffer());
          if (!(bytes[field] instanceof Uint8Array) || raw.length !== bytes[field].length ||
            !raw.every((value, index) => value === bytes[field][index])) throw new Error('Browser byte mismatch');
        }
      }
      if (policy === 'blocked') {
        let rejected = false;
        try { api.prepareModules({ chacha: bytes.chacha }); } catch (error) { rejected = error instanceof WebAssembly.CompileError; }
        if (!rejected) throw new Error('CSP did not block Wasm compilation');
        return window.checkAES(api, bytes, vectors.aes, false);
      }
      if (policy === 'classic') return window.checkAES(api, {}, vectors.aes, false);
      if (policy === 'chacha-only') return window.checkChaCha(api, bytes, vectors.chacha);
      if (!window.evalBlocked) throw new Error('JavaScript eval must remain blocked');
      let bundleChecks = 0;
      for (const entry of entries) {
        const bundled = await import('/bundle-' + entry + '.mjs');
        bundleChecks += window.checkAlgorithm(entry, bundled, bundled.modules, vectors);
      }
      const prepared = api.prepareModules(bytes);
      return { bundles: bundleChecks, direct: window.checkAES(api, prepared, vectors.aes) +
        window.checkChaCha(api, prepared, vectors.chacha) + window.checkChaCha(api, prepared, vectors.xchacha, true) +
        window.checkSalsa(api, prepared, vectors.salsa) + window.checkAESModes(api, prepared, vectors.aesModes) };
    }, { policy, serialized: JSON.stringify(vectors), names: policy === 'chacha-only' ? ['chacha', 'chacha-simd'] : moduleNames,
      entries: Object.keys(algorithmEntries) });
    assert.deepEqual(errors, []);
    if (policy === 'classic') assert(!requests.some(path => /\/bytes\/|\.wasm$/.test(path)));
    if (policy === 'chacha-only') assert(!requests.some(path => /aes|salsa|\/index\.|\/cjs\//.test(path)),
      'Direct browser entry loads no unrelated algorithms');
    await page.close();
  }
} finally {
  if (browser) await browser.close();
  await new Promise(done => server.close(done));
}
const report = { tarball: tarball.split(sep).pop(), sha256: createHash('sha256').update(readFileSync(tarball)).digest('hex'),
  files: inventory.length, nodeChecks, browserChecks, types: ['nodenext', 'bundler', 'legacy', 'classic'],
  byteEquality: moduleNames.length, treeShaking };
writeFileSync(join(scratch, 'result.json'), JSON.stringify(report, null, 2) + '\n');
console.log('Installed package validated:', report);
console.log('Report:', join(scratch, 'result.json'));
