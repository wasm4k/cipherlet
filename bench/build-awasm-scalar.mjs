// Rebuild an unmodified pinned reference in scratch; never edit references/.
import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdirSync, readFileSync, renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createCipheriv, createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fixture } from './cases.mjs';

const [sourceArg, outputArg] = process.argv.slice(2);
assert(sourceArg && outputArg && process.env.AWASM_COMPILER,
  'Usage: AWASM_COMPILER=/path/to/compiler/codegen.js node bench/build-awasm-scalar.mjs SOURCE SCRATCH_OUTPUT');
const source = resolve(sourceArg), output = resolve(outputArg), compiler = resolve(process.env.AWASM_COMPILER);
assert(output !== source && !output.startsWith(source + '/'), 'Output must be outside the reference source');
assert(!existsSync(output), 'Use a new scratch output directory');
mkdirSync(output, { recursive: true });
// The copy itself may be interrupted while the shipped wrappers are present.
const manifestPath = join(output, 'scalar-build.json');
writeFileSync(manifestPath, '{"modules":{}}\n');
cpSync(source, output, { recursive: true,
  filter: path => !['node_modules', '.git', 'scalar-build.json'].includes(basename(path)) });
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
  flags: { reuseModule: true, wasmAsHex: false, useSIMD: false, nativeSIMD: false }, modules: {} };
const auditDir = join(output, 'scalar-audit'); mkdirSync(auditDir);
for (const name of ['aes_ctr', 'aes_cbc', 'aes_gcm', 'aes_kw', 'aes_kwp',
  'chacha20', 'chacha_poly1305', 'salsa20', 'salsa_poly1305', 'poly1305']) {
  const spec = MODULES[name], target = join(output, 'targets/wasm', name + '.js');
  assert(spec && existsSync(target), 'Missing reference module ' + name);
  const make = () => GENERATORS[spec.fn](spec.type, spec.opts);
  const flags = { ...spec.compilerOpts, reuseModule: true, wasmAsHex: false };
  const stock = decode(readFileSync(target, 'utf8'));
  const regenerated = decode(toWasm(make(), { ...flags, useSIMD: true }).modFn);
  assert(stock.equals(regenerated), 'SIMD rebuild differs from shipped ' + name + '; check pinned compiler/source');
  // GCM's GHASH uses explicit vectors and byte shuffles. lowerPatternJS
  // expands shuffles to integer shifts/masks in the Wasm emitter too.
  // Folding byte order into memory operations instead gives incorrect tags.
  const scalarFlags = { ...flags, useSIMD: false, nativeSIMD: false,
    ...(name === 'aes_gcm' ? { lowerSIMD: true, lowerPatternJS: true, patternMemoryEndianess: false } : {}) };
  const scalar = toWasm(make(), scalarFlags).modFn, bytes = decode(scalar);
  const binary = join(auditDir, name + '.wasm'); writeFileSync(binary, bytes);
  const wat = execFileSync(process.env.WASM2WAT || 'wasm2wat', [binary], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  assert(!/\bv128\b|\b[if]\d+x\d+\./.test(wat), 'SIMD found in scalar reference ' + name);
  execFileSync(process.env.WASM_VALIDATE || 'wasm-validate', ['--disable-simd', binary]);
  assert(WebAssembly.validate(bytes), 'Invalid Wasm ' + name);
  writeFileSync(join(auditDir, name + '.wat'), wat);
  writeFileSync(target, '// Scalar benchmark rebuild from unchanged upstream sources.\n' + scalar);
  manifest.modules[name] = { bytes: bytes.length, simd: false, flags: scalarFlags, sha256: hash(bytes),
    wrapperSha256: hash(readFileSync(target)), shippedSha256: hash(stock), shippedReproduced: true };
  console.log(name, bytes.length, 'bytes; scalar audited; shipped build reproduced');
}
// A valid scalar module can still miscompile GHASH. Check the generated
// public wrapper independently before publishing any audited hashes.
const { gcm } = await import(pathToFileURL(join(output, 'wasm.js')));
let checks = 0;
for (const bits of [128, 192, 256]) for (const ivSize of [12, 16, 31]) {
  const iv = Uint8Array.from({ length: ivSize }, (_, i) => 7 * i + 3);
  for (const size of [0, 1, 15, 16, 17, 63, 64, 65, 1500, 4096, 53247, 53248, 53249, 65535, 65536, 65537, 1048576]) {
    const { key, input, aad } = fixture(bits, size);
    const auth = aad.subarray(0, size % 3 === 0 ? 32 : size % 3 === 1 ? 13 : 0);
    const c = createCipheriv('aes-' + bits + '-gcm', key, iv);
    c.setAAD(auth);
    const expected = Buffer.concat([c.update(input), c.final(), c.getAuthTag()]);
    const ct = gcm(key, iv, auth).encrypt(input);
    assert(expected.equals(ct), 'Scalar GCM ciphertext/tag mismatch: ' + [bits, ivSize, size]);
    assert.deepEqual(gcm(key, iv, auth).decrypt(ct), input);
    ct[ct.length - 1] ^= 1;
    assert.throws(() => gcm(key, iv, auth).decrypt(ct));
    checks += 3;
  }
}
console.log(checks, 'scalar GCM encryption, decryption and tamper checks passed');
manifest.sources = Object.fromEntries(['src/modules/ciphers.ts', 'src/modules/mac.ts', 'src/modules/index.ts']
  .map(file => [relative(output, join(output, file)), hash(readFileSync(join(source, file)))]));
writeFileSync(manifestPath + '.tmp', JSON.stringify(manifest, null, 2) + '\n');
renameSync(manifestPath + '.tmp', manifestPath);
