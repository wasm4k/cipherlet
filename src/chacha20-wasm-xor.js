'use strict';

var createChaCha20 = require('./chacha20.js').createChaCha20;
var wasm = require('./wasm-instances.js');
var createSession = require('./wasm-session.js');

/**
 * Prepare raw IETF ChaCha20 XOR on one fixed Wasm page. Select the SIMD
 * binary when available, otherwise a supplied scalar binary. A SIMD-only
 * request fails synchronously on an unsupported engine. No Poly1305 session.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./chacha20-wasm-xor').ChaChaXorOptions} options Caller-loaded binaries or exact instances.
 * @returns {import('./chacha20-wasm-xor').ChaChaXor} Reusable XOR session; destroy after use.
 */
exports.createChaCha20Xor = function (key, options) {
  options = options || {};
  var supplied = options.instances || options.modules;
  function backend(options, variant, owner) {
    var kernels = wasm.kernels(options, 1, owner);
    var simd = kernels.get('chachaSimd', true);
    if (!simd && !supplied.chacha) throw new Error('supported ChaCha SIMD or scalar Wasm required');
    var stream = simd || kernels.get('chacha');
    var b = new Uint8Array(kernels.buffer);
    if (owner) owner.clear(b);
    return { backend: 'wasm', simd: !!simd, bytes: b, words: new Uint32Array(kernels.buffer), r: stream.r };
  }
  backend.withInstances = wasm.withInstances;
  backend.instanceName = options.instances && options.instances.chachaSimd !== undefined ? 'chachaSimd' : 'chacha';
  return createSession(createChaCha20, backend, key, options, false, 'xor', 'xor');
};
