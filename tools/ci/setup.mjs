// Pinned development tools live outside the checkout and never enter the package.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
assert(process.env.RUNNER_TEMP && process.env.GITHUB_ENV, 'Requires runner scratch and environment files');
const directory = join(resolve(process.env.RUNNER_TEMP), 'cipherlet-ci');
const modules = join(directory, 'node_modules'), build = join(directory, 'build');
mkdirSync(build, { recursive: true });
const environment = {
  CRYPTO4K_BUILD_DIR: build, TMPDIR: directory, npm_config_cache: join(directory, 'npm-cache'),
  PLAYWRIGHT_BROWSERS_PATH: join(directory, 'browsers'),
  ACORN: join(modules, 'acorn/dist/acorn.mjs'), ESBUILD: join(modules, 'esbuild/lib/main.js'),
  TERSER: join(modules, 'terser/main.js'), TSC: join(modules, 'typescript/bin/tsc'),
  PLAYWRIGHT: join(modules, 'playwright/index.mjs'),
  NOBLE_CIPHERS: join(modules, '@noble/ciphers/aes.js'),
  NOBLE_CHACHA: join(modules, '@noble/ciphers/chacha.js'),
  NOBLE_SALSA: join(modules, '@noble/ciphers/salsa.js'),
  AWASM_NOBLE: join(modules, '@awasm/noble/wasm.js'),
  CLANG: 'clang-19',
  WASM_OPT: join(directory, 'binaryen-version_120/bin/wasm-opt'),
  WASM2WAT: join(directory, 'wabt-1.0.36/bin/wasm2wat'),
  WASM_VALIDATE: join(directory, 'wabt-1.0.36/bin/wasm-validate'),
  PYTHONDONTWRITEBYTECODE: '1'
};
Object.assign(process.env, environment);
for (const file of ['package.json', 'package-lock.json']) copyFileSync(join(root, file), join(directory, file));
execFileSync('npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: directory, stdio: 'inherit' });
// Public release downloads avoid the REST API's shared anonymous request limit.
const archives = [
  { name: 'binaryen', url: 'https://github.com/WebAssembly/binaryen/releases/download/version_120/binaryen-version_120-x86_64-linux.tar.gz',
    sha256: 'ddb097af51d1bdb17300d986b0de7d97422f1933dedb4c9eda3510e0bf4076cc' },
  { name: 'wabt', url: 'https://github.com/WebAssembly/wabt/releases/download/1.0.36/wabt-1.0.36-ubuntu-20.04.tar.gz',
    sha256: '4aa0929db06c2376cc76f6d9e920dbde2ea6f1fd55bbaed6cd65167e9e39ecd3' }
];
const downloads = await Promise.allSettled(archives.map(async archive => {
  const response = await fetch(archive.url, { signal: AbortSignal.timeout(60000) });
  assert(response.ok, archive.name + ' download failed: ' + response.status);
  const bytes = Buffer.from(await response.arrayBuffer());
  assert.equal(createHash('sha256').update(bytes).digest('hex'), archive.sha256, archive.name + ' checksum');
  const filename = join(directory, archive.name + '.tar.gz');
  writeFileSync(filename, bytes);
  execFileSync('tar', ['-xzf', filename, '-C', directory], { stdio: 'inherit' });
}));
for (const download of downloads) if (download.status === 'rejected') throw download.reason;
execFileSync(process.execPath, [join(modules, 'playwright/cli.js'), 'install', '--with-deps', '--only-shell', 'chromium'],
  { cwd: directory, stdio: 'inherit' });
appendFileSync(process.env.GITHUB_ENV, Object.entries(environment).map(([name, value]) => name + '=' + value + '\n').join(''));
console.log('CI tools installed');
