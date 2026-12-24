// Resolve optional development references without installing runtime dependencies.
import { readFileSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { resolve, dirname, join, relative } from 'node:path';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';

export function referenceEntries(names) {
  const entries = {};
  if (names.includes('noble')) entries.noble = { entry: process.env.NOBLE_CIPHERS || 'references/noble-ciphers/src/aes.ts', exports: ['ctr', 'cbc', 'gcm'] };
  if (names.some(name => ['awasm', 'awasmStream', 'awasmClone'].includes(name))) {
    if (!process.env.AWASM_NOBLE) throw new Error('Set AWASM_NOBLE to the compiled wasm.js entry');
    const modes = (process.env.BENCH_MODES || 'ctr,cbc,gcm').split(',');
    entries.awasm = { entry: process.env.AWASM_NOBLE, exports: ['ctr', 'cbc', 'gcm'],
      backends: Object.fromEntries(modes.map(mode => [mode, 'aes_' + mode])) };
  }
  if (names.includes('awasmJs')) {
    if (!process.env.AWASM_JS && !process.env.AWASM_NOBLE) throw new Error('Set AWASM_JS or AWASM_NOBLE');
    entries.awasmJs = { entry: process.env.AWASM_JS || join(dirname(process.env.AWASM_NOBLE), 'js.js'), exports: ['ctr', 'cbc', 'gcm'] };
  }
  if (names.includes('asmcrypto')) {
    if (!process.env.ASMCRYPTO) throw new Error('Set ASMCRYPTO to asmcrypto.all.es5.mjs');
    entries.asmcrypto = { entry: process.env.ASMCRYPTO, exports: ['AES_CTR', 'AES_CBC', 'AES_GCM'] };
  }
  if (names.includes('stablelib')) {
    if (!process.env.STABLELIB) throw new Error('Set STABLELIB to the @stablelib package directory');
    for (const [name, symbol] of [['aes', 'AES'], ['ctr', 'CTR'], ['gcm', 'GCM']])
      entries['stablelib_' + name] = { entry: join(process.env.STABLELIB, name, 'lib', name + '.js'), exports: [symbol], library: 'stablelib' };
  }
  return Object.fromEntries(Object.entries(entries).map(([name, value]) => [name, { ...value, entry: resolve(value.entry) }]));
}

export function referenceMetadata(entries) {
  const hash = file => createHash('sha256').update(readFileSync(file)).digest('hex');
  // awasm embeds each target as base64 in generated JavaScript. Decode one
  // target into scratch and let wabt inspect its instructions. This records
  // the actual target feature set instead of relying on a package description
  // that may change independently of the generated module.
  const targetSimd = file => {
    const source = readFileSync(file, 'utf8');
    const match = source.match(/atob\(\s*(['"])([^'"]+)\1\s*\)/);
    if (!match) throw new Error('Cannot locate embedded Wasm in ' + file);
    const scratch = mkdtempSync(join(process.env.TMPDIR || tmpdir(), 'cipherlet-awasm-'));
    const binary = join(scratch, 'target.wasm');
    try {
      writeFileSync(binary, Buffer.from(match[2], 'base64'));
      const wat = execFileSync(process.env.WASM2WAT || 'wasm2wat', [binary], { encoding: 'utf8' });
      return /\bv128\b|\b[if]\d+x\d+\./.test(wat);
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  };
  return Object.fromEntries(Object.entries(entries).map(([name, { entry, backends }]) => {
    let dir = dirname(entry);
    while (!existsSync(join(dir, 'package.json')) && dirname(dir) !== dir) dir = dirname(dir);
    const pkg = existsSync(join(dir, 'package.json')) ? JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) : {};
    const metadata = { package: pkg.name, version: pkg.version, entry: relative(dir, entry), sha256: hash(entry) };
    if (name === 'awasm' && existsSync(join(dir, 'scalar-build.json'))) {
      metadata.scalarBuild = JSON.parse(readFileSync(join(dir, 'scalar-build.json'), 'utf8'));
      for (const stem of Object.values(backends || { ctr: 'aes_ctr', cbc: 'aes_cbc', gcm: 'aes_gcm' })) {
        const audited = metadata.scalarBuild.modules[stem];
        if (!audited || audited.simd !== false || audited.wrapperSha256 !== hash(join(dir, 'targets/wasm', stem + '.js')))
          throw new Error('Reference is not an audited scalar build: ' + stem);
      }
    }
    if (existsSync(join(dir, '.git')))
      metadata.revision = execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    if (name === 'awasm' || name === 'awasmJs') {
      const backend = name === 'awasm' ? 'wasm' : 'js';
      metadata.backendHashes = {};
      if (backend === 'wasm') metadata.backendSimd = {};
      for (const [mode, stem] of Object.entries(backends || { ctr: 'aes_ctr', cbc: 'aes_cbc', gcm: 'aes_gcm' })) {
        const file = join(dir, 'targets', backend, stem + '.js');
        if (!existsSync(file)) throw new Error(`${pkg.name} ${pkg.version} has no ${backend} target for ${stem}`);
        metadata.backendHashes[mode] = hash(file);
        if (backend === 'wasm') metadata.backendSimd[mode] = targetSimd(file);
      }
    }
    return [name, metadata];
  }));
}

export async function loadReferences(entries) {
  const libraries = {};
  for (const [name, config] of Object.entries(entries)) {
    const module = await import(pathToFileURL(config.entry));
    Object.assign(libraries[config.library || name] ||= {}, module);
  }
  return libraries;
}
