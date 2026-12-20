'use strict';

var wasm = require('./wasm-instances.js');

/**
 * Wasm backend for ChaCha20/XChaCha20; an optional SIMD kernel falls back to
 * the supplied scalar kernel when synchronous feature detection rejects it.
 * @type {import('./chacha20').ChaCha20Backend}
 */
function chachaWasm(options, extended, owner) {
  var supplied = owner ? owner.instances : options.modules;
  if (!supplied || !Object.prototype.hasOwnProperty.call(supplied, 'chacha'))
    throw new Error('ChaCha scalar fallback required');
  var kernels = wasm.kernels(options, 1, owner);
  var simd = kernels.get('chachaSimd', true);
  var kernel = simd || kernels.get('chacha');
  var bytes = new Uint8Array(kernels.buffer);
  if (owner) owner.clear(bytes);
  return {
    bytes: bytes, words: new Uint32Array(kernels.buffer), backend: 'wasm', simd: !!simd,
    r: kernel.r, k: kernel.k, u: kernel.u, f: kernel.f, h: kernel.h, b: kernel.b, e: kernel.e
  };
}
chachaWasm.withInstances = function (initialize, key, options, capacity, variant) {
  return wasm.withInstances.call(chachaWasm, initialize, key, options, capacity, variant);
};
chachaWasm.instanceName = 'chacha';
exports.chachaWasm = chachaWasm;
