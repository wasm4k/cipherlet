'use strict';

var wasm = require('./wasm-instances.js');

function kernelName(supplied) {
  if (!supplied) throw new Error('Salsa Wasm modules or instances required');
  var scalar = Object.prototype.hasOwnProperty.call(supplied, 'salsa');
  var simd = Object.prototype.hasOwnProperty.call(supplied, 'salsaSimd');
  if (scalar === simd) throw new Error('select exactly one Salsa Wasm kernel');
  return simd ? 'salsaSimd' : 'salsa';
}

function complete(kernel) {
  if (!kernel || typeof kernel.r !== 'function' || typeof kernel.k !== 'function' ||
      typeof kernel.u !== 'function' || typeof kernel.f !== 'function' ||
      typeof kernel.h !== 'function' || typeof kernel.b !== 'function' ||
      typeof kernel.z !== 'function' || typeof kernel.c !== 'function')
    throw new Error('complete Salsa Wasm kernel required');
  return kernel;
}

/**
 * Wasm backend for Salsa20/XSalsa20. Exactly one complete scalar or SIMD module is selected.
 * @type {import('./salsa20').Salsa20Backend}
 */
function salsaWasm(options, extended, owner) {
  var supplied = owner ? owner.instances : options.modules;
  var selected = kernelName(supplied);
  var kernels = wasm.kernels(options, 1, owner);
  var kernel = complete(kernels.get(selected));
  var bytes = new Uint8Array(kernels.buffer);
  if (owner) owner.clear(bytes);
  return {
    bytes: bytes, words: new Uint32Array(kernels.buffer), backend: 'wasm', simd: selected === 'salsaSimd',
    r: kernel.r, k: kernel.k, u: kernel.u, f: kernel.f, h: kernel.h,
    b: kernel.b, z: kernel.z, c: kernel.c, e: kernel.e
  };
}
salsaWasm.withInstances = function (initialize, key, options, capacity, variant) {
  var selected = kernelName(options.instances);
  var backend = function (selectedOptions, selectedVariant, owner) {
    return salsaWasm(selectedOptions, selectedVariant, owner);
  };
  backend.instanceName = selected;
  return wasm.withInstances.call(backend, initialize, key, options, capacity, variant);
};
salsaWasm.instanceName = 'salsa';
exports.salsaWasm = salsaWasm;
