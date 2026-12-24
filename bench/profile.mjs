// Run separately from benchmarks: V8 profiling/tracing changes execution cost.
import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { Session } from 'node:inspector';
import lib from '../test/library.js';
import { createAES } from '../src/aes.js';
import { aesJS } from '../src/aes-js.js';
import { aesWasm } from '../src/aes-wasm.js';
import { prepareModules } from '../src/prepare.js';
import { chachaJS } from '../src/chacha-js.js';
import { salsaJS } from '../src/salsa-js.js';
import { loadModules, loadChaChaModules, loadSalsaModules } from '../tools/modules.mjs';
import { fixture } from './cases.mjs';

const algorithm = process.env.PROFILE_CIPHER || 'chacha';
const mode = process.env.PROFILE_MODE || (algorithm === 'aes' ? 'cbc' : algorithm === 'xts' ? 'xts' : algorithm === 'salsa' ? 'xor' : 'aead');
const backend = process.env.PROFILE_BACKEND || 'js';
const scope = process.env.PROFILE_SCOPE || 'public';
const direction = process.env.PROFILE_DIRECTION || 'encrypt';
const keyBits = Number(process.env.PROFILE_KEY_BITS || 256);
const size = Number(process.env.PROFILE_SIZE || 4096), seconds = Number(process.env.PROFILE_SECONDS || 10);
const cpuFile = process.env.PROFILE_CPU, allocationFile = process.env.PROFILE_ALLOC;
assert(!(cpuFile && allocationFile), 'Collect CPU and allocation profiles separately');
assert(['aes', 'chacha', 'xchacha', 'salsa', 'xsalsa', 'xts'].includes(algorithm) && ['js', 'wasm'].includes(backend));
assert(['public', 'kernel', 'lifetime'].includes(scope) && ['encrypt', 'decrypt'].includes(direction));
assert((algorithm === 'aes' ? [128, 192, 256] : algorithm === 'xts' ? [128, 256] : [256]).includes(keyBits));
assert(Number.isInteger(size) && size >= 16 && size <= 1048576 && seconds > 0 && seconds <= 60);
const isAES = algorithm === 'aes' || algorithm === 'xts', isSalsa = algorithm === 'salsa' || algorithm === 'xsalsa';
const f = fixture(algorithm === 'xts' ? keyBits * 2 : keyBits, size), output = new Uint8Array(size + 16);
const modules = backend === 'wasm' ? (isAES ? loadModules : isSalsa ? loadSalsaModules : loadChaChaModules)(process.env.CRYPTO4K_BUILD_DIR) : undefined;
if (modules && process.env.PROFILE_SCALAR === '1') {
  delete modules.ctrSimd; delete modules.forwardSimd; delete modules.inverseSimd; delete modules.chachaSimd; delete modules.salsaSimd;
}
let run, destroy, verify;
function checkGCM() {
  const oracle = createCipheriv('aes-' + keyBits + '-gcm', f.key, f.iv12);
  oracle.setAAD(f.aad);
  assert.deepEqual(output, new Uint8Array(Buffer.concat([oracle.update(f.input), oracle.final(), oracle.getAuthTag()])));
}
if (scope === 'lifetime') {
  assert(algorithm === 'aes' && mode === 'gcm' && direction === 'encrypt', 'Lifetime profiles cover AES-GCM encryption');
  const options = { backend: backend === 'js' ? aesJS : aesWasm, capacity: Math.max(65536, size),
    modules: modules && prepareModules(modules) };
  const counter = new DataView(f.key.buffer);
  new DataView(f.iv12.buffer).setUint32(8, 0);
  let sequence = 0;
  run = () => {
    counter.setUint32(f.key.length - 4, ++sequence);
    const context = createAES(f.key, options);
    try {
      return context.gcmEncrypt(f.iv12, f.input, output, f.aad);
    } finally {
      context.destroy();
    }
  };
  assert.equal(run(), output.length);
  checkGCM();
  verify = checkGCM;
} else if (scope === 'public') {
  assert((algorithm === 'aes' ? ['ctr', 'cbc', 'gcm', 'ccm', 'kw', 'kwp'] : algorithm === 'xts' ? ['xts'] : algorithm === 'salsa' ? ['xor'] : ['xor', 'aead']).includes(mode));
  const factory = { aes: 'createAES', chacha: 'createChaCha20', xchacha: 'createXChaCha20', salsa: 'createSalsa20', xsalsa: 'createXSalsa20', xts: 'createAESXTS' }[algorithm];
  const context = lib[factory](f.key, { backend, modules, capacity: 1048576, gcm: mode === 'gcm' });
  if (process.env.PROFILE_SHAPES === '1') {
    // Optional V8 diagnostics only; runtime code never uses engine intrinsics.
    const twin = lib[factory](f.key, { backend, modules, capacity: 1048576, gcm: mode === 'gcm' });
    const shape = new Function('a', 'b', 'return { fast: %HasFastProperties(a), sameMap: %HaveSameMap(a, b) };');
    console.log('Context shape:', shape(context, twin));
    twin.destroy();
  }
  const nonce = algorithm[0] === 'x' && algorithm !== 'xts' ? new Uint8Array([...f.iv12, ...f.iv12]) : algorithm === 'salsa' ? f.iv16.subarray(0, 8) : f.iv12;
  const sealed = new Uint8Array(size + 16);
  const operation = (decrypt, input, out) => {
    if (mode === 'xor') return context.xor(nonce, input, out);
    if (mode === 'aead') return context[decrypt ? 'decrypt' : 'encrypt'](nonce, input, out, f.aad);
    if (mode === 'xts') return context[decrypt ? 'decrypt' : 'encrypt'](f.iv16, input, out);
    if (mode === 'ctr') return context.ctr(f.iv16, input, out);
    if (mode === 'kw' || mode === 'kwp') return context[mode + (decrypt ? 'Unwrap' : 'Wrap')](input, out);
    return context[mode + (decrypt ? 'Decrypt' : 'Encrypt')](mode === 'cbc' ? f.iv16 : f.iv12, input, out, f.aad);
  };
  if (algorithm === 'aes' && mode === 'gcm' && direction === 'encrypt') {
    const nonceCounter = new DataView(f.iv12.buffer, f.iv12.byteOffset + 8, 4);
    let sequence = 0;
    run = () => {
      nonceCounter.setUint32(0, ++sequence);
      return context.gcmEncrypt(f.iv12, f.input, output, f.aad);
    };
    assert.equal(run(), output.length);
    checkGCM();
    verify = checkGCM;
  } else {
    const n = operation(false, f.input, sealed);
    const source = direction === 'decrypt' ? sealed.subarray(0, n) : f.input;
    run = () => operation(direction === 'decrypt', source, output);
    const length = run();
    assert.deepEqual(output.subarray(0, length), direction === 'decrypt' ? f.input : sealed.subarray(0, n));
  }
  destroy = () => context.destroy();
} else {
  // Direct core calls exclude public input/output copies and mode framing.
  // Repeated state here is a profiling fixture, never an application example.
  assert(['aes', 'chacha', 'salsa'].includes(algorithm));
  assert((isAES ? ['cbc', 'ctr', 'ghash', 'mac'] : ['xor', 'poly1305']).includes(mode));
  assert(size % 128 === 0, 'Kernel profiling uses complete scalar/SIMD batches');
  const pages = isAES ? 2 : 1;
  const memory = backend === 'wasm' ? new WebAssembly.Memory({ initial: pages, maximum: pages }) : null;
  const javascript = memory ? null : (isAES ? aesJS : isSalsa ? salsaJS : chachaJS)({});
  const buffer = memory ? memory.buffer : javascript.bytes.buffer, bytes = new Uint8Array(buffer);
  const instance = name => new WebAssembly.Instance(new WebAssembly.Module(modules[name]), { e: { m: memory } }).exports;
  const p = isAES ? 11824 : isSalsa ? 288 : 256;
  const windowSize = isAES ? 53248 : isSalsa ? 65024 : 65280;
  let length = Math.min(size, windowSize);
  bytes.set(f.input.subarray(0, length), p);
  if (isAES) {
    const core = memory ? instance('aes') : javascript, inverse = memory ? instance('inverse') : core;
    const hash = memory ? instance('ghash') : core, nr = keyBits / 32 + 6;
    // The JS factory initializes both tables. Wasm exports explicit initializers.
    if (memory) { core.t(); inverse.t(); }
    bytes.set(f.key, 8704);
    core.k(keyBits / 32);
    if (memory) inverse.k(nr);
    core.r(9216, 16, nr, 0, 128); (memory ? hash.k : hash.h)();
    bytes.set(f.iv16, 9184); bytes[9199] &= 248;
    if (mode === 'ctr') {
      const ctr = memory ? instance(modules.ctrSimd ? 'ctrSimd' : 'ctr') : core;
      if (memory && modules.ctrSimd) { ctr.k(nr); run = () => ctr.r(p, length, nr); }
      else run = memory ? () => ctr.r(p, length, nr, 128) : () => core.r(p, length, nr, 1, 128);
    } else if (mode === 'ghash') {
      const gh = memory && modules.ctrSimd ? instance('ctrSimd') : hash;
      run = () => gh.u(p, length);
    } else if (mode === 'mac') run = memory ? () => core.m(p, length, nr) : () => core.r(p, length, nr, 3, 128);
    else if (direction === 'encrypt') run = () => core.r(p, length, nr, 2, 128);
    else {
      const inv = memory && modules.inverseSimd ? instance('inverseSimd') : inverse;
      if (memory && modules.inverseSimd) inv.k(nr);
      run = memory ? () => inv.r(p, length, nr) : () => core.d(p, length, nr);
    }
  } else {
    // ChaCha SIMD includes its own Poly1305. Salsa uses the scalar module for authentication.
    const accelerator = modules?.[algorithm + 'Simd'] && (!isSalsa || mode === 'xor');
    if (isSalsa && accelerator)
      assert(size % 256 === 0, 'Salsa SIMD requires complete four-block batches');
    const core = memory ? instance(accelerator ? algorithm + 'Simd' : algorithm) : javascript;
    bytes.set(f.key);
    bytes.set(isSalsa ? f.iv16.subarray(0, 8) : f.iv12, 32);
    if (mode === 'poly1305') {
      bytes.set(f.key, 64);
      core.k();
      run = () => core.u(p, length);
    } else run = () => core.r(p, length, 1, 0);
  }
  if (size > length) {
    const kernel = run;
    run = () => { for (let pos = 0; pos < size; pos += length) { length = Math.min(windowSize, size - pos); kernel(); } };
  }
  destroy = () => bytes.fill(0);
}
// Inspector sampling starts after setup and warmup. Command-line V8 tracing
// still covers both phases, separated by the markers below.
const warmup = performance.now() + 500;
while (performance.now() < warmup) for (let i = 0; i < 64; i++) run();
let session;
const post = (method, params = {}) => new Promise((resolve, reject) =>
  session.post(method, params, (error, result) => error ? reject(error) : resolve(result)));
if (cpuFile || allocationFile) { session = new Session(); session.connect(); }
if (cpuFile) {
  await post('Profiler.enable');
  await post('Profiler.setSamplingInterval', { interval: 500 });
  await post('Profiler.start');
}
if (allocationFile) await post('HeapProfiler.startSampling', {
  samplingInterval: 4096,
  // Include transient views even if a collection happens before sampling ends.
  includeObjectsCollectedByMajorGC: true, includeObjectsCollectedByMinorGC: true
});
console.log('PROFILE WARM');
const deadline = performance.now() + seconds * 1000;
let operations = 0;
while (performance.now() < deadline) {
  for (let i = 0; i < 64; i++) run();
  operations += 64;
}
console.log('PROFILE END');
if (cpuFile) writeFileSync(cpuFile, JSON.stringify((await post('Profiler.stop')).profile));
if (allocationFile) {
  const { profile } = await post('HeapProfiler.stopSampling');
  writeFileSync(allocationFile, JSON.stringify({ engine: process.version, algorithm, mode, backend, scope,
    direction, keyBits, size, operations, samplingInterval: 4096, includesCollected: true, profile }));
}
if (session) session.disconnect();
verify?.();
destroy?.();
console.log('Profile workload completed:', scope, algorithm, mode, direction, backend, size);
