'use strict';

var wasm = require('./wasm-instances.js');

function kernelName(supplied) {
  if (!supplied) throw new Error('ChaCha Wasm modules or instances required');
  var scalar = Object.prototype.hasOwnProperty.call(supplied, 'chacha');
  var simd = Object.prototype.hasOwnProperty.call(supplied, 'chachaSimd');
  if (scalar === simd) throw new Error('select exactly one ChaCha Wasm kernel');
  return simd ? 'chachaSimd' : 'chacha';
}

/**
 * Wasm backend for ChaCha20/XChaCha20; a lone SIMD module is selected exactly.
 * @type {import('./chacha20').ChaCha20Backend}
 */
function chachaWasm(options, extended, owner) {
  var supplied = owner ? owner.instances : options.modules;
  var selected = kernelName(supplied);
  var kernels = wasm.kernels(options, 1, owner);
  var kernel = kernels.get(selected);
  var bytes = new Uint8Array(kernels.buffer);
  if (owner) owner.clear(bytes);
  return {
    bytes: bytes, words: new Uint32Array(kernels.buffer), backend: 'wasm', simd: selected === 'chachaSimd',
    r: kernel.r, k: kernel.k, u: kernel.u, f: kernel.f, h: kernel.h, b: kernel.b, e: kernel.e
  };
}
chachaWasm.withInstances = function (initialize, key, options, capacity, variant) {
  var instances = options.instances;
  var name = kernelName(instances);
  var backend = function (selectedOptions, selectedVariant, owner) {
    return chachaWasm(selectedOptions, selectedVariant, owner);
  };
  backend.instanceName = name;
  return wasm.withInstances.call(backend, initialize, key, options, capacity, variant);
};
chachaWasm.instanceName = 'chacha';
exports.chachaWasm = chachaWasm;
