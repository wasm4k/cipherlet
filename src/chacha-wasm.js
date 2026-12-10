'use strict';

var wasm = require('./wasm-instances.js');

/**
 * Wasm backend for ChaCha20/XChaCha20; optional SIMD retains the scalar fallback.
 * @type {import('./chacha20').ChaCha20Backend}
 */
function chachaWasm(options, extended, owner) {
  var kernels = wasm.kernels(options, 1, owner);
  var scalar = kernels.get('chacha', 'rhkufb'), accelerated = kernels.get('chachaSimd', 'r', true);
  var bytes = new Uint8Array(kernels.buffer);
  if (owner) owner.clear(bytes);
  function run(p, n, counter) {
    if (n < 256) scalar.r(p, n, counter);
    else accelerated.r(p, n, counter);
  }
  return {
    bytes: bytes, words: new Uint32Array(kernels.buffer), backend: 'wasm', simd: !!accelerated,
    r: accelerated ? run : scalar.r, k: scalar.k, u: scalar.u, f: scalar.f, h: scalar.h, b: scalar.b
  };
}
chachaWasm.withInstances = wasm.withInstances;
chachaWasm.instanceName = 'chacha';
exports.chachaWasm = chachaWasm;
