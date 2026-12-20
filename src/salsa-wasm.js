'use strict';

var wasm = require('./wasm-instances.js');

/**
 * Wasm backend for Salsa20/XSalsa20; optional SIMD retains the scalar fallback.
 * @type {import('./salsa20').Salsa20Backend}
 */
function salsaWasm(options, extended, owner) {
  var kernels = wasm.kernels(options, 1, owner);
  var scalar = kernels.get('salsa'), accelerated = kernels.get('salsaSimd', true);
  var bytes = new Uint8Array(kernels.buffer);
  if (owner) owner.clear(bytes);
  function run(p, n, low, high) {
    if (n < 256) { scalar.r(p, n, low, high); return; }
    var body = n - n % 256, nextLow = low + body / 64;
    accelerated.r(p, body, low, high);
    if (body < n) scalar.r(p + body, n - body, nextLow >>> 0,
      (high + Math.floor(nextLow / 4294967296)) >>> 0);
  }
  return {
    bytes: bytes, words: new Uint32Array(kernels.buffer), backend: 'wasm', simd: !!accelerated,
    r: accelerated ? run : scalar.r, k: scalar.k, u: scalar.u, f: scalar.f, h: scalar.h,
    b: scalar.b, z: scalar.z, c: scalar.c, e: scalar.e
  };
}
salsaWasm.withInstances = function (initialize, key, options, capacity, variant) {
  var backend = function (selectedOptions, selectedVariant, owner) {
    return salsaWasm(selectedOptions, selectedVariant, owner);
  };
  backend.instanceName = 'salsa';
  return wasm.withInstances.call(backend, initialize, key, options, capacity, variant);
};
salsaWasm.instanceName = 'salsa';
exports.salsaWasm = salsaWasm;
