// Build a complete release in scratch, then pack that directory without hooks.
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { esmSource } from './runtime-esm.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
if (process.argv.includes('--check-staged')) {
  assert(existsSync(join(root, 'dist/cjs/aes.js')) && existsSync(join(root, 'wasm/chacha.wasm')),
    'Use npm run package to build and pack the complete release in CRYPTO4K_BUILD_DIR');
  process.exit(0);
}
const options = process.argv.slice(2);
assert(options.every(option => ['--from-build', '--with-measurements'].includes(option)),
  'Usage: node tools/package.mjs [--from-build] [--with-measurements]');
assert(process.env.CRYPTO4K_BUILD_DIR && process.env.ACORN, 'Set CRYPTO4K_BUILD_DIR and the external build tool paths');
const build = resolve(process.env.CRYPTO4K_BUILD_DIR);
assert(build !== root && !build.startsWith(root + '/'), 'Package output must be outside the source tree');
mkdirSync(build, { recursive: true });
execFileSync(process.env.PYTHON || 'python3', ['tools/build.py', '--features=simd128',
  ...(options.includes('--from-build') ? ['--audit-only'] : [])], { cwd: root, stdio: 'inherit' });
execFileSync(process.execPath, ['tools/performance-doc.mjs', '--check', build], { cwd: root, stdio: 'inherit' });

const acorn = await import(pathToFileURL(resolve(process.env.ACORN)));
const stage = mkdtempSync(join(build, 'package-'));
const metadata = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const audit = JSON.parse(readFileSync(join(build, 'sizes.json'), 'utf8'));
const names = ['aes', 'inverse', 'ctr', 'ghash', 'aes-ctr', 'aes-gcm', 'aes-inverse', 'chacha', 'salsa',
  'aes-xts-forward', 'aes-xts-decrypt',
  'ctr-simd', 'aes-ctr-simd', 'aes-gcm-simd', 'forward-simd', 'inverse-simd',
  'chacha-simd', 'salsa-simd'];
assert.deepEqual(Object.keys(audit).sort(), names.slice().sort(), 'Package every audited scalar and SIMD module');

function write(file, content) {
  const target = join(stage, file);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, content);
}

function copy(source, target = source) {
  const destination = join(stage, target);
  mkdirSync(dirname(destination), { recursive: true });
  copyFileSync(join(root, source), destination);
}

function javascript(file, source, esm = false) {
  acorn.parse(source, { ecmaVersion: esm ? 2015 : 5, sourceType: esm ? 'module' : 'script' });
  write(file, source);
}

const sources = new Map(readdirSync(join(root, 'src')).filter(file => file.endsWith('.js'))
  .map(file => [file, readFileSync(join(root, 'src', file), 'utf8')]));
const defaultModules = new Set([...sources].filter(([, source]) => /^module\.exports =/m.test(source))
  .map(([file]) => './' + file));
for (const [file, source] of sources) {
  javascript('dist/cjs/' + file, source);
  javascript('dist/esm/' + file.replace(/\.js$/, '.mjs'), esmSource(source, acorn, defaultModules), true);
}
for (const file of readdirSync(join(root, 'src')).filter(file => file.endsWith('.d.ts'))) {
  copy('src/' + file, 'dist/cjs/' + file);
  write('dist/esm/' + file.replace(/\.d\.ts$/, '.d.mts'),
    readFileSync(join(root, 'src', file), 'utf8').replace(/(from '\.[^']+)\.js'/g, "$1.mjs'"));
}

for (const name of names) {
  const bytes = readFileSync(join(build, name + '.wasm'));
  assert(bytes.length === audit[name].bytes && bytes.length <= 4096, 'Audited Wasm size: ' + name);
  assert(WebAssembly.validate(bytes), 'Valid Wasm: ' + name);
  write('wasm/' + name + '.wasm', bytes);
  const payload = JSON.stringify(bytes.toString('base64')) + ', ' + bytes.length;
  const comment = '/** Wasm bytes from this package release; shared and read-only by convention. */\n';
  javascript('dist/cjs/bytes/' + name + '.js', "'use strict';\nvar decode = require('../base64.js');\n" +
    comment + 'module.exports = decode(' + payload + ');\n');
  javascript('dist/esm/bytes/' + name + '.mjs', "import decode from '../base64.mjs';\n" +
    comment + 'var bytes = /* @__PURE__ */ decode(' + payload + ');\nexport default bytes;\n', true);
  write('dist/cjs/bytes/' + name + '.d.ts', comment + 'declare var bytes: Uint8Array;\nexport = bytes;\n');
  write('dist/esm/bytes/' + name + '.d.mts', comment + 'declare var bytes: Uint8Array;\nexport default bytes;\n');
}
for (const file of ['README.md', 'docs/usage.md', 'docs/performance.md', 'CHANGELOG.md', 'SECURITY.md', 'LICENSE', 'NOTICE']) copy(file);
if (options.includes('--with-measurements')) {
  execFileSync(process.execPath, ['tools/ci/measure.mjs', '--check'], { cwd: root, stdio: 'inherit' });
  copyFileSync(join(build, 'measurements/PERFORMANCE.md'), join(stage, 'PERFORMANCE.md'));
  metadata.files.push('PERFORMANCE.md');
}
for (const file of readdirSync(join(root, 'licenses'))) copy('licenses/' + file);
// Consumers receive only ready-to-use artifacts and no development/install hooks.
delete metadata.scripts;
write('package.json', JSON.stringify(metadata, null, 2) + '\n');

const release = join(build, 'release');
mkdirSync(release, { recursive: true });
const packed = JSON.parse(execFileSync(process.env.NPM || 'npm',
  ['pack', '--ignore-scripts', '--json', '--pack-destination', release],
  { cwd: stage, encoding: 'utf8', env: { ...process.env, npm_config_update_notifier: 'false' } }));
assert.equal(packed.length, 1);
assert(!packed[0].files.some(file => /(?:^|\/)(?:manifest|sizes|toolchain)\.json$/.test(file.path)));
console.log('Package directory:', stage);
console.log('Tarball:', join(release, packed[0].filename));
console.log('Packed bytes:', packed[0].size, '; unpacked bytes:', packed[0].unpackedSize, '; files:', packed[0].files.length);
