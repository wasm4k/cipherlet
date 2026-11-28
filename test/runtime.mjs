// Verify runtime contracts independently of numerical cipher cross-checks.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { loadModules, loadChaChaModules } from '../tools/modules.mjs';
const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
const modules = loadModules(dir), scalarModules = { ...modules }, chachaModules = loadChaChaModules(dir);
delete scalarModules.ctrSimd; delete scalarModules.inverseSimd;
let blocked = false, allocations = 0, simdAllowed = true;
const buffers = [], memories = [];
const runtimeModules = {};
function tracked(Constructor) {
  return new Proxy(Constructor, {
    construct(target, args) {
      allocations++;
      if (blocked) throw new Error('operation allocated ' + target.name);
      if (target === WebAssembly.Module && !simdAllowed &&
          (args[0] === modules.ctrSimd || args[0] === modules.inverseSimd || args[0] === chachaModules.chachaSimd)) throw new Error('compiled unsupported SIMD');
      const result = new target(...args);
      if (result instanceof ArrayBuffer) buffers.push(result);
      return result;
    }
  });
}
const wasm = {
  validate(bytes) {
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
  ArrayBuffer: tracked(ArrayBuffer), WebAssembly: wasm,
  Promise: function () { throw new Error('Promise in runtime'); },
  require(name) { assert(name in runtimeModules); return runtimeModules[name]; },
  module: { exports: {} }
});
for (const name of ['js.js', 'chacha-js.js', 'chacha.js', 'index.js']) {
  sandbox.module = { exports: {} };
  vm.runInContext('(function (module, exports, require) {\n' + readFileSync('src/' + name, 'utf8') +
    '\n}(module, module.exports, require));', sandbox);
  runtimeModules['./' + name] = sandbox.module.exports;
}
sandbox.exports = runtimeModules['./index.js'];
assert.equal(allocations, 0, 'importing code must not allocate crypto state');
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
  const before = allocations, cbc = output.subarray(0, 65552), ctr = output.subarray(0, input.length);
  const savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = function () { throw new Error('operation allocated a view'); };
  blocked = true;
  try {
    context.ctr(iv, input, output); context.ctr(iv, ctr, plain);
    assert.deepEqual(plain.slice(0, input.length), input);
    context.cbcEncrypt(iv, input, output); assert.equal(context.cbcDecrypt(iv, cbc, plain), input.length);
    context.gcmEncrypt(iv, input, output, aad); assert.equal(context.gcmDecrypt(iv, output, plain, aad), input.length);
    context.destroy();
  } finally { blocked = false; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before, 'no constructor calls during operations or destruction');
}
for (const extended of [false, true]) for (const variant of ['js', 'scalar', ...(chachaModules.chachaSimd ? ['simd', 'unsupported'] : [])]) {
  simdAllowed = variant !== 'unsupported';
  const backend = variant === 'js' ? 'js' : 'wasm';
  const nonce = new Uint8Array(extended ? 24 : 12);
  const context = sandbox.exports[extended ? 'createXChaCha20' : 'createChaCha20'](new Uint8Array(32).fill(7), { backend,
    modules: variant === 'scalar' ? { chacha: chachaModules.chacha } : chachaModules, capacity: input.length });
  assert.equal(context.simd, variant === 'simd');
  const before = allocations, cipher = output.subarray(0, input.length);
  const savedSubarray = Uint8Array.prototype.subarray;
  Uint8Array.prototype.subarray = function () { throw new Error('operation allocated a view'); };
  blocked = true;
  try {
    context.xor(nonce, input, output); context.xor(nonce, cipher, plain);
    assert.deepEqual(plain.slice(0, input.length), input);
    context.encrypt(nonce, input, output, aad);
    assert.equal(context.decrypt(nonce, output, plain, aad), input.length);
    output[output.length - 1] ^= 1;
    assert.equal(context.decrypt(nonce, output, plain, aad), -1);
    context.destroy();
  } finally { blocked = false; Uint8Array.prototype.subarray = savedSubarray; }
  assert.equal(allocations, before, 'ChaCha/XChaCha calls allocate no buffers/views');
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
for (const memory of memories) {
  assert.throws(() => memory.grow(1), RangeError);
  assert(new Uint8Array(memory.buffer).every(x => x === 0), 'destroy erases Wasm state');
}
for (const buffer of buffers) assert(new Uint8Array(buffer).every(x => x === 0), 'destroy erases JS state');
console.log('Runtime: no implicit setup, no per-call buffers/views, fixed memory and full erasure passed');
