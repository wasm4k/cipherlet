'use strict';

var createXChaCha20 = require('./xchacha20.js').createXChaCha20;
var wasm = require('./wasm-instances.js');
var createSession = require('./wasm-session.js');

/**
 * Prepare raw XChaCha20 XOR on one fixed Wasm page using exactly one
 * supplied scalar or SIMD kernel. Unsupported SIMD throws during setup.
 * No Poly1305 session.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./xchacha20-wasm-xor').XChaChaXorOptions} options Caller-loaded binaries or exact instances.
 * @returns {import('./xchacha20-wasm-xor').XChaChaXor} Reusable XOR session; destroy after use.
 */
exports.createXChaCha20Xor = function (key, options) {
  options = options || {};
  var supplied = options.instances || options.modules;
  var scalar = supplied && Object.prototype.hasOwnProperty.call(supplied, 'chacha');
  var simd = supplied && Object.prototype.hasOwnProperty.call(supplied, 'chachaSimd');
  if (scalar === simd) throw new Error('select exactly one ChaCha Wasm kernel');
  var selected = simd ? 'chachaSimd' : 'chacha';
  function backend(options, variant, owner) {
    var kernels = wasm.kernels(options, 1, owner);
    var stream = kernels.get(selected);
    var bytes = new Uint8Array(kernels.buffer);
    if (owner) owner.clear(bytes);
    return {
      backend: 'wasm', simd: selected === 'chachaSimd', bytes: bytes,
      words: new Uint32Array(kernels.buffer), r: stream.r, h: stream.h
    };
  }
  backend.withInstances = wasm.withInstances;
  backend.instanceName = selected;
  return createSession(createXChaCha20, backend, key, options, false, 'xor', 'xor');
};
