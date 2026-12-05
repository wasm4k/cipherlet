// Build a complete release in scratch, then pack that directory without hooks.
import assert from 'node:assert/strict';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { runtimeExpression } from './runtime-bundle.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
if (process.argv.includes('--check-staged')) {
  assert(existsSync(join(root, 'dist/cjs/index.js')) && existsSync(join(root, 'wasm/chacha.wasm')),
    'Use npm run package to build and pack the complete release in CRYPTO4K_BUILD_DIR');
  process.exit(0);
}
assert(process.argv.length === 2, 'Usage: node tools/package.mjs');
assert(process.env.CRYPTO4K_BUILD_DIR && process.env.ACORN, 'Set CRYPTO4K_BUILD_DIR and the external build tool paths');
const build = resolve(process.env.CRYPTO4K_BUILD_DIR);
assert(build !== root && !build.startsWith(root + '/'), 'Package output must be outside the source tree');
mkdirSync(build, { recursive: true });
execFileSync(process.env.PYTHON || 'python3', ['tools/build.py', '--features=simd128'], { cwd: root, stdio: 'inherit' });
execFileSync(process.execPath, ['tools/bundle.mjs'], { cwd: root, stdio: 'inherit' });

const acorn = await import(pathToFileURL(resolve(process.env.ACORN)));
const stage = mkdtempSync(join(build, 'package-'));
const metadata = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const audit = JSON.parse(readFileSync(join(build, 'sizes.json'), 'utf8'));
const api = createRequire(import.meta.url)(join(root, 'src/index.js'));
const publicNames = Object.keys(api);
assert(publicNames.every(name => /^[A-Za-z_$][\w$]*$/.test(name)));
const names = ['aes', 'inverse', 'ctr', 'ghash', 'chacha', 'salsa',
  'ctr-simd', 'forward-simd', 'inverse-simd', 'chacha-simd', 'salsa-simd'];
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

for (const file of readdirSync(join(root, 'src'))) {
  if (file.endsWith('.js')) javascript('dist/cjs/' + file, readFileSync(join(root, 'src', file), 'utf8'));
}
copy('src/index.d.ts', 'dist/cjs/index.d.ts');
const declarations = "export * from '../cjs/index.js';\n";
write('dist/node/index.d.mts', declarations);
write('dist/esm/index.d.mts', declarations);
javascript('dist/node/index.mjs', "import runtime from '../cjs/index.js';\n" +
  publicNames.map(name => 'export var ' + name + ' = runtime.' + name + ';').join('\n') + '\n', true);
javascript('dist/esm/index.mjs', 'var runtime = ' + runtimeExpression(join(root, 'src'), acorn) + ';\n' +
  publicNames.map(name => 'export var ' + name + ' = runtime.' + name + ';').join('\n') + '\n', true);
javascript('dist/esm/base64.mjs', 'var decode = ' + runtimeExpression(join(root, 'src'), acorn, 'base64.js') +
  ';\nexport default decode;\n', true);

for (const name of names) {
  const bytes = readFileSync(join(build, name + '.wasm'));
  assert(bytes.length === audit[name].bytes && bytes.length <= 4096, 'Audited Wasm size: ' + name);
  assert(WebAssembly.validate(bytes), 'Valid Wasm: ' + name);
  write('wasm/' + name + '.wasm', bytes);
  const payload = JSON.stringify(bytes.toString('base64')) + ', ' + bytes.length;
  const comment = '/** Wasm bytes from this package release; shared and read-only by convention. */\n';
  javascript('dist/cjs/bytes/' + name + '.js', "'use strict';\nvar decode = require('../base64.js');\n" +
    comment + 'module.exports = decode(' + payload + ');\n');
  javascript('dist/node/bytes/' + name + '.mjs', "import bytes from '../../cjs/bytes/" + name + ".js';\n" +
    comment + 'export default bytes;\n', true);
  javascript('dist/esm/bytes/' + name + '.mjs', "import decode from '../base64.mjs';\n" +
    comment + 'var bytes = decode(' + payload + ');\nexport default bytes;\n', true);
  write('dist/cjs/bytes/' + name + '.d.ts', comment + 'declare var bytes: Uint8Array;\nexport = bytes;\n');
  for (const format of ['node', 'esm']) {
    write('dist/' + format + '/bytes/' + name + '.d.mts', comment +
      'declare var bytes: Uint8Array;\nexport default bytes;\n');
  }
}
javascript('dist/browser/crypto4k.js', readFileSync(join(build, 'crypto4k.js'), 'utf8'));
write('dist/browser/crypto4k.d.ts', "declare var crypto4k: typeof import('../cjs/index.js');\n");
// Keep declaration links useful both in the source checkout and the package.
write('README.md', readFileSync(join(root, 'README.md'), 'utf8')
  .replaceAll('](src/index.d.ts)', '](dist/cjs/index.d.ts)'));
for (const file of ['LICENSE', 'NOTICE', 'bench/README.md', 'bench/experiments.md']) copy(file);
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
