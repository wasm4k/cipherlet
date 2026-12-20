// Verify runtime contracts independently of numerical cipher cross-checks.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { dirname, resolve } from 'node:path';
import { loadModules, loadAESModeModules, loadChaChaModules, loadSalsaModules } from '../tools/modules.mjs';
const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
const salsaModules = loadSalsaModules(dir);
const scalarSalsaModules = { salsa: salsaModules.salsa };
const simdSalsaModules = salsaModules.salsaSimd ? { ...scalarSalsaModules, salsaSimd: salsaModules.salsaSimd } : null;
const isSalsaFactory = name => name === 'createSalsa20' || name === 'createXSalsa20';
const modules = loadModules(dir), scalarModules = { ...modules }, aesModeModules = loadAESModeModules(dir);
const chachaModules = loadChaChaModules(dir);
delete scalarModules.ctrSimd; delete scalarModules.inverseSimd; delete scalarModules.forwardSimd;
let blocked = false, allocations = 0, windowViews = 0, simdAllowed = true;
let moduleCompilations = 0, featureChecks = 0;
let setupChunkViews = 0;
const buffers = [], memories = [];
const fullBufferViews = [];
const runtimeModules = {};
const nativeSubarray = Uint8Array.prototype.subarray;
function checkWindowView(source, view) {
  assert.equal(view.buffer, source.buffer, 'temporary views share the existing data buffer');
  assert(view.byteLength <= 65536, 'temporary views fit a bounded window');
  windowViews++;
  return view;
}
function windowSubarray(start, end) {
  return checkWindowView(this, nativeSubarray.call(this, start, end));
}
function tracked(Constructor) {
  return new Proxy(Constructor, {
    construct(target, args) {
      if (blocked && (target === Uint8Array || target === Uint16Array || target === Uint32Array ||
          target === Int32Array) && args[0] instanceof ArrayBuffer)
        return checkWindowView({ buffer: args[0] }, new target(...args));
      allocations++;
      if (target === WebAssembly.Module) moduleCompilations++;
      if (blocked) throw new Error('operation allocated ' + target.name);
      if (target === WebAssembly.Module && !simdAllowed &&
          (args[0] === modules.ctrSimd || args[0] === modules.inverseSimd || args[0] === modules.forwardSimd ||
           args[0] === aesModeModules.aesCtrSimd || args[0] === aesModeModules.aesGcmSimd ||
           args[0] === aesModeModules.aesCbcDecryptSimd ||
           args[0] === aesModeModules.aesXtsForwardSimd || args[0] === aesModeModules.aesXtsDecryptSimd ||
           args[0] === chachaModules.chachaSimd || args[0] === salsaModules.salsaSimd))
        throw new Error('compiled unsupported SIMD');
      const result = new target(...args);
      if (result instanceof ArrayBuffer) buffers.push(result);
      if (target === Uint8Array && args[0] instanceof ArrayBuffer && result.byteLength === 4096)
        setupChunkViews++;
      if ((target === Uint8Array || target === Uint32Array || target === Int32Array) &&
          args.length === 1 && args[0] instanceof ArrayBuffer)
        fullBufferViews.push(result);
      return result;
    }
  });
}
const wasm = {
  validate(bytes) {
    featureChecks++;
    if (blocked) throw new Error('feature detection during an operation');
    return simdAllowed && WebAssembly.validate(bytes);
  },
  Module: tracked(WebAssembly.Module), Instance: tracked(WebAssembly.Instance),
  Memory: new Proxy(WebAssembly.Memory, {
    construct(target, args) {
      assert.equal(args[0].initial, args[0].maximum, 'fixed memory limits');
      if (blocked) throw new Error('operation allocated memory');
      const memory = new target(...args); memories.push(memory); return memory;
    }
  })
};
const sandbox = vm.createContext({
  Uint8Array: tracked(Uint8Array), Uint16Array: tracked(Uint16Array), Uint32Array: tracked(Uint32Array),
  Int32Array: tracked(Int32Array),
  ArrayBuffer: tracked(ArrayBuffer), WebAssembly: wasm,
  Promise: function () { throw new Error('Promise in runtime'); }
});
function loadRuntime(file) {
  file = resolve(file);
  if (runtimeModules[file]) return runtimeModules[file];
  const execute = vm.runInContext('(function (module, exports, require) {\n' +
    readFileSync(file, 'utf8') + '\n})', sandbox);
  const module = { exports: {} };
  execute(module, module.exports, name => loadRuntime(resolve(dirname(file), name)));
  runtimeModules[file] = module.exports;
  return module.exports;
}
sandbox.exports = loadRuntime('test/library.js');
assert.equal(allocations, 0, 'importing code must not allocate crypto state');
// Compiled code may be reused, while every context owns independently erasable memory.
const allModules = { ...modules, ...aesModeModules, ...chachaModules, ...salsaModules };
const prepared = sandbox.exports.prepareModules(allModules);
const beforeReuse = { moduleCompilations, featureChecks };
const reused = sandbox.exports.prepareModules(prepared);
assert.equal(reused.aes, prepared.aes);
assert(Object.isFrozen(prepared) && Object.isFrozen(prepared.aes));
// Backends, cipher operations and copy helpers share their full-memory views.
// The handwritten AES asm.js module must construct its own two heap views.
for (const backend of ['js', 'wasm']) {
  for (const factory of ['createAES', 'createAESXTS', 'createChaCha20', 'createXChaCha20', 'createSalsa20', 'createXSalsa20']) {
    const key = new Uint8Array(factory === 'createAESXTS' ? 64 : 32); key[0] = 1;
    const before = fullBufferViews.length, chunksBefore = setupChunkViews;
    const selected = isSalsaFactory(factory) ? { salsa: prepared.salsa } :
      factory === 'createChaCha20' || factory === 'createXChaCha20' ? { chacha: prepared.chacha } : prepared;
    const context = sandbox.exports[factory](key, { backend, modules: selected, capacity: 64 });
    const expected = backend === 'js' && factory.startsWith('createAES') ? 4 : 2;
    assert.equal(fullBufferViews.length - before, expected, factory + ' shares backend memory views');
    assert.equal(setupChunkViews, chunksBefore, factory + ' needs no 4 KiB transfer views at 64-byte capacity');
    context.destroy();
  }
}
for (const factory of ['createAES', 'createAESXTS', 'createChaCha20', 'createXChaCha20', 'createSalsa20', 'createXSalsa20']) {
  const key = new Uint8Array(factory === 'createAESXTS' ? 64 : 32);
  key[0] = 1;
  const selected = isSalsaFactory(factory) ? { salsa: prepared.salsa } :
    factory === 'createChaCha20' || factory === 'createXChaCha20' ? { chacha: prepared.chacha } : prepared;
  const first = sandbox.exports[factory](key, { backend: 'wasm', modules: selected });
  const firstMemory = memories[memories.length - 1];
  key[0] = 2;
  const second = sandbox.exports[factory](key, { backend: 'wasm', modules: selected });
  const secondMemory = memories[memories.length - 1];
  assert.notEqual(firstMemory, secondMemory);
  const saved = new Uint8Array(secondMemory.buffer).slice();
  first.destroy();
  assert(new Uint8Array(firstMemory.buffer).every(value => value === 0));
  assert.deepEqual(new Uint8Array(secondMemory.buffer), saved);
  second.destroy();
}
assert.deepEqual({ moduleCompilations, featureChecks }, beforeReuse, 'prepared contexts do not recompile or repeat feature checks');
const copiedBytes = new Uint8Array(modules.aes);
const ownedCode = sandbox.exports.prepareModules({ aes: copiedBytes });
copiedBytes.fill(0);
const ownedContext = sandbox.exports.createAES(new Uint8Array(16), {
  backend: 'wasm', modules: { ...prepared, aes: ownedCode.aes }, gcm: false
});
ownedContext.destroy();
const fakeByteArray = {
  [Symbol.toStringTag]: 'Uint8Array', BYTES_PER_ELEMENT: 1, length: 16,
  byteLength: 16, byteOffset: 0, buffer: new ArrayBuffer(16)
};
assert.throws(() => sandbox.exports.createAES(fakeByteArray, {
  backend: 'wasm', modules: { ...prepared, ghash: undefined }, gcm: false
}), /AES key length/, 'typed-array validation rejects lookalike objects');
const savedIsView = sandbox.ArrayBuffer.isView;
sandbox.ArrayBuffer.isView = undefined;
try {
  const legacyViewContext = sandbox.exports.createAES(new Uint8Array(16), {
    backend: 'wasm', modules: { ...prepared, ghash: undefined }, gcm: false
  });
  legacyViewContext.destroy();
} finally {
  sandbox.ArrayBuffer.isView = savedIsView;
}
assert.throws(() => sandbox.exports.prepareModules({ aes: new Uint8Array([0]) }));
assert.throws(() => sandbox.exports.prepareModules({ aes: {} }));
assert.throws(() => sandbox.exports.prepareModules(null), /modules/);
function appendCustomSection(bytes, extraLength) {
  const name = [4, 99, 117, 115, 116];
  const sectionLength = name.length + extraLength;
  const encodedLength = [];
  let value = sectionLength;
  do {
    let byte = value & 127;
    value >>>= 7;
    if (value) byte |= 128;
    encodedLength.push(byte);
  } while (value);
  const result = new Uint8Array(bytes.length + 1 + encodedLength.length + sectionLength);
  result.set(bytes);
  let at = bytes.length;
  result[at++] = 0;
  result.set(encodedLength, at); at += encodedLength.length;
  result.set(name, at);
  return result;
}
const largerThanReleaseLimit = sandbox.exports.prepareModules({ aes: appendCustomSection(modules.aes, 5000) });
assert(largerThanReleaseLimit.aes.byteLength > 4096, 'runtime accepts valid caller-modified modules above the release size limit');
const oversizedContext = sandbox.exports.createAES(new Uint8Array(16), {
  backend: 'wasm', modules: { ...prepared, aes: largerThanReleaseLimit.aes, ghash: undefined }, gcm: false
});
assert.equal(oversizedContext.backend, 'wasm', 'runtime can instantiate a valid oversized caller module');
oversizedContext.destroy();
simdAllowed = false;
const unsupportedCode = sandbox.exports.prepareModules(allModules);
const preparedFallback = sandbox.exports.createAES(new Uint8Array(16), { backend: 'wasm', modules: unsupportedCode });
assert.equal(preparedFallback.simd, false);
preparedFallback.destroy();
simdAllowed = true;
// Optional exact SIMD kernels select the supplied scalar kernel during setup.
// Simulate an engine that rejects every SIMD binary during synchronous setup.
simdAllowed = false;
const exactKey = new Uint8Array(32);
const exactCtrFallback = sandbox.exports.createAESCipher('ctr', exactKey, {
  modules: { kernel: aesModeModules.aesCtr, kernelSimd: aesModeModules.aesCtrSimd }
});
assert.equal(exactCtrFallback.simd, false, 'exact AES-CTR uses its scalar fallback');
exactCtrFallback.destroy();
const exactCcmFallback = sandbox.exports.createAESCipher('ccm', exactKey, {
  modules: { aes: modules.aes, ctr: aesModeModules.aesCtr, ctrSimd: aesModeModules.aesCtrSimd }
});
assert.equal(exactCcmFallback.simd, false, 'CCM uses its scalar CTR fallback');
exactCcmFallback.destroy();
const exactGcmFallback = sandbox.exports.createAESCipher('gcm', exactKey, {
  modules: { kernel: aesModeModules.aesGcm, kernelSimd: aesModeModules.aesGcmSimd }
});
assert.equal(exactGcmFallback.simd, false, 'exact AES-GCM uses its scalar fallback');
exactGcmFallback.destroy();
if (modules.inverseSimd) {
  const exactCbcFallback = sandbox.exports.createAESDecipher('cbc', exactKey, {
    modules: { kernel: aesModeModules.aesInverse, kernelSimd: modules.inverseSimd }
  });
  assert.equal(exactCbcFallback.simd, false, 'exact AES-CBC decryption uses its scalar fallback');
  exactCbcFallback.destroy();
}
for (const factory of ['createChaCha20', 'createXChaCha20']) {
  const fallback = sandbox.exports[factory](new Uint8Array(32), {
    backend: 'wasm', modules: { chacha: unsupportedCode.chacha, chachaSimd: unsupportedCode.chachaSimd }
  });
  assert.equal(fallback.simd, false, 'ChaCha must use scalar when optional SIMD is unsupported');
  fallback.destroy();
}
if (unsupportedCode.salsaSimd) for (const factory of ['createSalsa20', 'createXSalsa20']) {
  const fallback = sandbox.exports[factory](new Uint8Array(32), {
    backend: 'wasm', modules: { salsa: unsupportedCode.salsa, salsaSimd: unsupportedCode.salsaSimd }
  });
  assert.equal(fallback.simd, false, 'Salsa must use scalar when optional SIMD is unsupported');
  fallback.destroy();
}
simdAllowed = true;
const input = new Uint8Array(65536).fill(9), iv = new Uint8Array(16), aad = new Uint8Array(20003).fill(6);
const output = new Uint8Array(65552), plain = new Uint8Array(65552);
for (const variant of ['scalar', 'js', ...(modules.ctrSimd ? ['simd', 'unsupported'] : []),
  ...(modules.inverseSimd ? ['inverse-only'] : [])]) {
  simdAllowed = variant !== 'unsupported';
  const backend = variant === 'js' ? 'js' : 'wasm';
  const context = sandbox.exports.createAES(new Uint8Array(32), {
    backend, modules: variant === 'scalar' ? scalarModules : variant === 'inverse-only' ?
      { ...scalarModules, inverseSimd: modules.inverseSimd } : modules, capacity: input.length
  });
  assert.equal(context.simd, variant === 'simd' || variant === 'inverse-only');
  assert.equal((backend === 'wasm' ? memories[memories.length - 1].buffer : buffers[buffers.length - 1]).byteLength, 131072);
  const before = allocations, cbc = output.subarray(0, 65552), ctr = output.subarray(0, input.length);
  const savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = windowSubarray;
  blocked = true;
  try {
    context.ctr(iv, input, output); context.ctr(iv, ctr, plain);
    assert.deepEqual(plain.slice(0, input.length), input);
    context.cbcEncrypt(iv, input, output); assert.equal(context.cbcDecrypt(iv, cbc, plain), input.length);
    context.gcmEncrypt(iv, input, output, aad); assert.equal(context.gcmDecrypt(iv, output, plain, aad), input.length);
    context.destroy();
  } finally { blocked = false; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before, 'no data buffers or runtime setup during operations or destruction');
}
// Disabling GCM needs no GHASH binary and pins memory to one page, at any capacity.
for (const backend of ['js', 'wasm']) for (const capacity of [16, 1048576]) {
  const selected = { ...modules }; delete selected.ghash;
  const context = sandbox.exports.createAES(new Uint8Array(32), { backend, modules: selected, capacity, gcm: false });
  assert.equal(context.gcm, false);
  assert.equal(context.wrapCapacity, Math.min(capacity, 53240));
  assert.equal((backend === 'wasm' ? memories[memories.length - 1].buffer : buffers[buffers.length - 1]).byteLength, 65536);
  assert.throws(() => context.gcmEncrypt(iv, input, output), capacity === 16 ? /capacity/ : /disabled/);
  assert.throws(() => context.gcmDecrypt(iv, new Uint8Array(), output), /disabled/);
  const source = input.subarray(0, Math.min(capacity, input.length));
  const cbc = output.subarray(0, source.length + 16), nonce = new Uint8Array(12);
  const before = allocations, savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = windowSubarray;
  blocked = true;
  try {
    context.ctr(iv, source, output);
    context.cbcEncrypt(iv, source, output); assert.equal(context.cbcDecrypt(iv, cbc, plain), source.length);
    assert.deepEqual(plain.slice(0, source.length), source);
    context.ccmEncrypt(nonce, source, output, aad); assert.equal(context.ccmDecrypt(nonce, cbc, plain, aad), source.length);
    assert.deepEqual(plain.slice(0, source.length), source); context.destroy();
  } finally { blocked = false; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before);
}
for (const capacity of [16, 65536, 1048576]) for (const extended of [false, true]) for (const variant of ['js', 'scalar', ...(chachaModules.chachaSimd ? ['simd', 'unsupported'] : [])]) {
  const input = new Uint8Array(capacity).fill(9), output = new Uint8Array(capacity + 16), plain = new Uint8Array(capacity + 16);
  simdAllowed = variant !== 'unsupported';
  const backend = variant === 'js' ? 'js' : 'wasm';
  const nonce = new Uint8Array(extended ? 24 : 12);
  const selectedModules = variant === 'scalar' ? { chacha: chachaModules.chacha } :
    variant === 'simd' || variant === 'unsupported' ? chachaModules : undefined;
  const context = sandbox.exports[extended ? 'createXChaCha20' : 'createChaCha20'](new Uint8Array(32).fill(7), { backend,
    modules: selectedModules, capacity: input.length });
  assert.equal(context.simd, variant === 'simd');
  assert.equal((backend === 'wasm' ? memories[memories.length - 1].buffer : buffers[buffers.length - 1]).byteLength, 65536);
  const before = allocations, cipher = output.subarray(0, input.length);
  const overlap = new Uint8Array(capacity + 49);
  const overlapCipher = overlap.subarray(0, capacity + 16), overlapPlain = overlap.subarray(33, 33 + capacity);
  const shorter = [1500, 8191, 16383, 1500].map(n => input.subarray(0, Math.min(n, input.length)));
  const shortCipher = shorter.map(bytes => output.subarray(0, bytes.length));
  const savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = windowSubarray;
  blocked = true;
  try {
    context.xor(nonce, input, output); context.xor(nonce, cipher, plain);
    assert.deepEqual(plain.slice(0, input.length), input);
    for (let i = 0; i < shorter.length; i++) {
      context.xor(nonce, shorter[i], output); context.xor(nonce, shortCipher[i], plain);
      assert.deepEqual(plain.slice(0, shorter[i].length), shorter[i]);
    }
    context.encrypt(nonce, input, output, aad);
    assert.equal(context.decrypt(nonce, output, plain, aad), input.length);
    output[output.length - 1] ^= 1;
    assert.equal(context.decrypt(nonce, output, plain, aad), -1);
    context.encrypt(nonce, input, overlapCipher, aad);
    assert.equal(context.decrypt(nonce, overlapCipher, overlapPlain, aad), capacity);
    assert.deepEqual(overlapPlain, input, 'bounded forward-overlap decryption');
    context.destroy();
  } finally { blocked = false; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before, 'ChaCha/XChaCha calls allocate no data buffers');
}
simdAllowed = true;
for (const capacity of [16, 65536, 1048576]) for (const extended of [false, true]) for (const variant of ['js', 'scalar', ...(salsaModules.salsaSimd ? ['simd'] : [])]) {
  simdAllowed = variant !== 'unsupported';
  const backend = variant === 'js' ? 'js' : 'wasm';
  const context = sandbox.exports[extended ? 'createXSalsa20' : 'createSalsa20'](new Uint8Array(32).fill(7), {
    backend, modules: variant === 'simd' ? simdSalsaModules : scalarSalsaModules, capacity });
  assert.equal(context.simd, variant === 'simd');
  const state = backend === 'wasm' ? memories[memories.length - 1].buffer : buffers[buffers.length - 1];
  assert.equal(state.byteLength, 65536);
  const authState = new Uint8Array(state, 64, 128);
  const secretKeyScratch = new Uint8Array(state, 256, 32);
  const input = new Uint8Array(capacity).fill(9), output = new Uint8Array(capacity + (extended ? 16 : 0)), plain = new Uint8Array(capacity);
  const nonce = new Uint8Array(extended ? 24 : 8), cipher = output.subarray(0, capacity);
  const overlap = new Uint8Array(capacity + 49);
  const overlapCipher = overlap.subarray(0, capacity + 16), overlapPlain = overlap.subarray(33, 33 + capacity);
  const before = allocations, savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = windowSubarray;
  blocked = true;
  try {
    context.xor(nonce, input, output); context.xor(nonce, cipher, plain); assert.deepEqual(plain, input);
    if (extended) {
      context.encrypt(nonce, input, output);
      assert(authState.every(x => x === 0), 'secretbox encryption erases consumed authenticator state');
      assert(secretKeyScratch.every(x => x === 0), 'secretbox encryption erases the initial stream key');
      assert.equal(context.decrypt(nonce, output, plain), capacity);
      assert(authState.every(x => x === 0), 'secretbox decryption erases consumed authenticator state');
      assert(secretKeyScratch.every(x => x === 0), 'secretbox decryption erases the initial stream key');
      assert.deepEqual(plain, input); output[0] ^= 1; plain.fill(0xa5);
      assert.equal(context.decrypt(nonce, output, plain), -1); assert(plain.every(x => x === 0xa5));
      assert(authState.every(x => x === 0), 'secretbox failure erases consumed authenticator state');
      context.encrypt(nonce, input, overlapCipher);
      assert.equal(context.decrypt(nonce, overlapCipher, overlapPlain), capacity);
      assert.deepEqual(overlapPlain, input, 'bounded secretbox forward overlap');
    }
    context.destroy();
  } finally { blocked = false; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before, 'Salsa/XSalsa calls allocate no data buffers');
}
simdAllowed = true;
for (const backend of ['js', 'wasm']) {
  const key = new Uint8Array(64).fill(7); key[32] = 8;
  const aes = sandbox.exports.createAES(key.subarray(0, 32), { backend, modules, capacity: input.length });
  const xts = sandbox.exports.createAESXTS(key, { backend, modules, capacity: input.length });
  assert.equal((backend === 'wasm' ? memories[memories.length - 1].buffer : buffers[buffers.length - 1]).byteLength, 65536);
  const salsa = sandbox.exports.createSalsa20(key.subarray(0, 32), { backend, modules: scalarSalsaModules, capacity: input.length });
  const xsalsa = sandbox.exports.createXSalsa20(key.subarray(0, 32), { backend, modules: scalarSalsaModules, capacity: input.length });
  const nonce8 = new Uint8Array(8), nonce24 = new Uint8Array(24), nonce12 = new Uint8Array(12);
  const kwInput = input.subarray(0, 24), kwOut = output.subarray(0, 32), ccmOut = output.subarray(0, input.length + 16);
  const streamOut = output.subarray(0, input.length), secretboxOut = output.subarray(0, input.length + 16);
  const before = allocations, savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = windowSubarray;
  blocked = true;
  try {
    aes.kwWrap(kwInput, output); assert.equal(aes.kwUnwrap(kwOut, plain), 24);
    aes.kwpWrap(kwInput, output); assert.equal(aes.kwpUnwrap(kwOut, plain), 24);
    aes.ccmEncrypt(nonce12, input, output, aad); assert.equal(aes.ccmDecrypt(nonce12, ccmOut, plain, aad), input.length);
    output[0] ^= 1; assert.throws(() => aes.ccmDecrypt(nonce12, ccmOut, plain, aad), /CCM authentication failed/);
    xts.encrypt(iv, input, output); xts.decrypt(iv, streamOut, plain); assert.deepEqual(plain.slice(0, input.length), input);
    salsa.xor(nonce8, input, output); salsa.xor(nonce8, streamOut, plain); assert.deepEqual(plain.slice(0, input.length), input);
    xsalsa.encrypt(nonce24, input, output); assert.equal(xsalsa.decrypt(nonce24, secretboxOut, plain), input.length);
    assert.deepEqual(plain.slice(0, input.length), input);
    output[0] ^= 1; assert.equal(xsalsa.decrypt(nonce24, secretboxOut, plain), -1);
    aes.destroy(); xts.destroy(); salsa.destroy(); xsalsa.destroy();
  } finally { blocked = false; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before, 'new modes allocate no data buffers');
}
if (modules.inverseSimd || modules.forwardSimd) for (const variant of ['scalar', 'simd', 'unsupported',
  ...(modules.forwardSimd ? ['forward-only'] : []), ...(modules.inverseSimd ? ['inverse-only'] : [])]) {
  simdAllowed = variant !== 'unsupported';
  const key = new Uint8Array(64).fill(7); key[32] = 8;
  const context = sandbox.exports.createAESXTS(key, { backend: 'wasm',
    modules: variant === 'scalar' ? scalarModules : variant === 'forward-only' ? { ...scalarModules, forwardSimd: modules.forwardSimd } :
      variant === 'inverse-only' ? { ...scalarModules, inverseSimd: modules.inverseSimd } : modules, capacity: input.length });
  assert.equal(context.simd, variant === 'simd' || variant === 'forward-only' || variant === 'inverse-only');
  assert.equal(memories[memories.length - 1].buffer.byteLength, 65536);
  const before = allocations, cipher = output.subarray(0, input.length);
  const savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = windowSubarray;
  blocked = true;
  try {
    context.encrypt(iv, input, output); context.decrypt(iv, cipher, plain);
    assert.deepEqual(plain.slice(0, input.length), input); context.destroy();
  } finally { blocked = false; simdAllowed = true; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before, 'XTS accelerators and fallbacks allocate no data buffers');
}
if (salsaModules.salsaSimd) {
  simdAllowed = false;
  const fallback = sandbox.exports.createXSalsa20(new Uint8Array(32).fill(7), {
    backend: 'wasm', modules: { salsa: unsupportedCode.salsa, salsaSimd: unsupportedCode.salsaSimd }
  });
  assert.equal(fallback.simd, false);
  fallback.destroy();
  simdAllowed = true;
}
// Native fill is optional: every context must erase its entire page(s) on
// older typed-array implementations, including unused scratch and payload.
for (const backend of ['js', 'wasm']) for (const [name, gcm] of [
  ['createAES', false], ['createAES', true], ['createAESXTS', false],
  ['createChaCha20', false], ['createXChaCha20', false],
  ['createSalsa20', false], ['createXSalsa20', false]
]) {
  const key = new Uint8Array(name === 'createAESXTS' ? 64 : 32).fill(7);
  if (key.length === 64) key[32] = 8;
  const selected = isSalsaFactory(name) ? scalarSalsaModules :
    name === 'createChaCha20' || name === 'createXChaCha20' ? { chacha: chachaModules.chacha } :
      { ...modules, ...chachaModules, ...salsaModules };
  const context = sandbox.exports[name](key, {
    backend,
    gcm,
    modules: selected
  });
  const buffer = backend === 'wasm' ? memories[memories.length - 1].buffer : buffers[buffers.length - 1];
  const state = new Uint8Array(buffer);
  state.fill(0xa5);
  const descriptor = Object.getOwnPropertyDescriptor(Uint8Array.prototype, 'fill');
  const before = allocations;
  Uint8Array.prototype.fill = undefined;
  blocked = true;
  try {
    context.destroy();
    context.destroy();
  } finally {
    blocked = false;
    if (descriptor) Object.defineProperty(Uint8Array.prototype, 'fill', descriptor);
    else delete Uint8Array.prototype.fill;
  }
  assert.equal(allocations, before, 'ES5 destruction allocates no data buffers');
  assert(state.every(x => x === 0), name + ' erases all memory without native fill');
}
// The fallback must also run where neither WebAssembly nor Promise exists.
sandbox.WebAssembly = undefined; sandbox.Promise = undefined;
for (const extended of [false, true]) {
  const fallbackContext = sandbox.exports[extended ? 'createXChaCha20' : 'createChaCha20'](new Uint8Array(32), { modules: chachaModules });
  const nonce = new Uint8Array(extended ? 24 : 12);
  assert.equal(fallbackContext.backend, 'js');
  blocked = true;
  try { fallbackContext.encrypt(nonce, input, output, aad); fallbackContext.destroy(); }
  finally { blocked = false; }
}
for (const name of ['createSalsa20', 'createXSalsa20', 'createAESXTS']) {
  const key = new Uint8Array(name === 'createAESXTS' ? 64 : 32).fill(7); if (key.length === 64) key[32] = 8;
  const context = sandbox.exports[name](key, { modules: name === 'createAESXTS' ? modules : scalarSalsaModules });
  assert.equal(context.backend, 'js');
  blocked = true;
  try {
    if (name === 'createSalsa20') context.xor(new Uint8Array(8), input, output);
    else context.encrypt(new Uint8Array(name === 'createAESXTS' ? 16 : 24), input, output);
    context.destroy();
  } finally { blocked = false; }
}
for (const memory of memories) {
  assert.throws(() => memory.grow(1), RangeError);
  assert(new Uint8Array(memory.buffer).every(x => x === 0), 'destroy erases Wasm state');
}
for (const buffer of buffers) assert(new Uint8Array(buffer).every(x => x === 0), 'destroy erases JS state');
assert(windowViews > 0, 'large inputs exercised temporary views');
console.log('Runtime: no implicit setup or per-call data buffers, shared bounded views, fixed memory and full erasure passed');
