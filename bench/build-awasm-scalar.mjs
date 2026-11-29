// Rebuild an unmodified pinned reference in scratch; never edit references/.
import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';

const [sourceArg, outputArg] = process.argv.slice(2);
assert(sourceArg && outputArg && process.env.AWASM_COMPILER,
  'Usage: AWASM_COMPILER=/path/to/compiler/codegen.js node bench/build-awasm-scalar.mjs SOURCE SCRATCH_OUTPUT');
const source = resolve(sourceArg), output = resolve(outputArg), compiler = resolve(process.env.AWASM_COMPILER);
assert(output !== source && !output.startsWith(source + '/'), 'Output must be outside the reference source');
assert(!existsSync(output), 'Use a new scratch output directory');
cpSync(source, output, { recursive: true, filter: path => !['node_modules', '.git'].includes(basename(path)) });
mkdirSync(join(output, 'node_modules/@awasm'), { recursive: true });
symlinkSync(dirname(compiler), join(output, 'node_modules/@awasm/compiler'), 'dir');
const { toWasm } = await import(pathToFileURL(compiler));
const { GENERATORS, MODULES } = await import(pathToFileURL(join(output, 'src/modules/index.ts')));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = text => {
  const match = text.match(/atob\(['"]([A-Za-z0-9+/=]+)['"]\)/);
  assert(match, 'Expected the pinned compiler base64 Wasm representation');
  return Buffer.from(match[1], 'base64');
};
const pkg = JSON.parse(readFileSync(join(source, 'package.json')));
const compilerPkg = JSON.parse(readFileSync(join(dirname(compiler), 'package.json')));
assert(compilerPkg.version === pkg.devDependencies['@awasm/compiler'], 'Use the reference package\'s pinned compiler');
const manifest = { package: pkg.name, version: pkg.version, compiler: compilerPkg.version,
  flags: { reuseModule: true, wasmAsHex: false, useSIMD: false, nativeSIMD: false },
  unsupportedScalar: ['aes_gcm'], modules: {} };
const auditDir = join(output, 'scalar-audit'); mkdirSync(auditDir);
// GCM has explicit SIMD. Pinned compiler 0.1.3's lowerSIMD path fails on it;
// preserve its shipped module and forbid calling it a scalar reference.
for (const name of ['aes_ctr', 'aes_cbc', 'aes_kw', 'aes_kwp',
  'chacha20', 'chacha_poly1305', 'salsa20', 'salsa_poly1305', 'poly1305']) {
  const spec = MODULES[name], target = join(output, 'targets/wasm', name + '.js');
  assert(spec && existsSync(target), 'Missing reference module ' + name);
  const make = () => GENERATORS[spec.fn](spec.type, spec.opts);
  const flags = { ...spec.compilerOpts, reuseModule: true, wasmAsHex: false };
  const stock = decode(readFileSync(target, 'utf8'));
  const regenerated = decode(toWasm(make(), { ...flags, useSIMD: true }).modFn);
  assert(stock.equals(regenerated), 'SIMD rebuild differs from shipped ' + name + '; check pinned compiler/source');
  const scalar = toWasm(make(), { ...flags, useSIMD: false, nativeSIMD: false }).modFn, bytes = decode(scalar);
  const binary = join(auditDir, name + '.wasm'); writeFileSync(binary, bytes);
  const wat = execFileSync(process.env.WASM2WAT || 'wasm2wat', [binary], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  assert(!/\bv128\b|\b[if]\d+x\d+\./.test(wat), 'SIMD found in scalar reference ' + name);
  assert(WebAssembly.validate(bytes), 'Invalid Wasm ' + name);
  writeFileSync(join(auditDir, name + '.wat'), wat);
  writeFileSync(target, '// Scalar benchmark rebuild from unchanged upstream sources.\n' + scalar);
  manifest.modules[name] = { bytes: bytes.length, simd: false, sha256: hash(bytes),
    wrapperSha256: hash(readFileSync(target)), shippedSha256: hash(stock), shippedReproduced: true };
  console.log(name, bytes.length, 'bytes; scalar audited; shipped build reproduced');
}
manifest.sources = Object.fromEntries(['src/modules/ciphers.ts', 'src/modules/mac.ts', 'src/modules/index.ts']
  .map(file => [relative(output, join(output, file)), hash(readFileSync(join(source, file)))]));
writeFileSync(join(output, 'scalar-build.json'), JSON.stringify(manifest, null, 2) + '\n');
