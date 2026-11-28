// Verify runtime contracts independently of numerical cipher cross-checks.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { loadModules } from '../tools/modules.mjs';
const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir, 'Set CRYPTO4K_BUILD_DIR');
const modules = loadModules(dir), scalarModules = { ...modules };
delete scalarModules.ctrSimd; delete scalarModules.inverseSimd;
let blocked = false, allocations = 0, simdAllowed = true;
const buffers = [], memories = [];
function tracked(Constructor) {
  return new Proxy(Constructor, {
    construct(target, args) {
      allocations++;
      if (blocked) throw new Error('operation allocated ' + target.name);
      if (target === WebAssembly.Module && !simdAllowed &&
          (args[0] === modules.ctrSimd || args[0] === modules.inverseSimd)) throw new Error('compiled unsupported SIMD');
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
  require(name) { assert.equal(name, './js.js'); return fallback; },
  module: { exports: {} }
});
vm.runInContext(readFileSync('src/js.js', 'utf8'), sandbox);
const fallback = sandbox.module.exports;
sandbox.exports = {};
vm.runInContext(readFileSync('src/index.js', 'utf8'), sandbox);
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
for (const memory of memories) {
  assert.throws(() => memory.grow(1), RangeError);
  assert(new Uint8Array(memory.buffer).every(x => x === 0), 'destroy erases Wasm state');
}
for (const buffer of buffers) assert(new Uint8Array(buffer).every(x => x === 0), 'destroy erases JS state');
console.log('Runtime: no implicit setup, no per-call buffers/views, fixed memory and full erasure passed');
