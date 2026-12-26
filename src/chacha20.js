'use strict';

var openContext = require('./context.js');
var isUint8Array = require('./typed-array.js');

/**
 * Prepare an IETF ChaCha20 key and its ChaCha20-Poly1305 AEAD operations.
 * Uses one fixed 64 KiB page. Pass options.instances to use caller-owned Wasm instances and memory.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./chacha20').ChaCha20Options} options Backend, modules and capacity.
 * @returns {import('./chacha20').ChaCha20} Reusable context; destroy after use.
 */
exports.createChaCha20 = function createChaCha20(key, options, nonceFactory) {
  options = options || {};
  if (!isUint8Array(key) || key.length !== 32) throw new Error('ChaCha20 key length');
  var capacity = options.capacity === undefined ? 65536 : options.capacity;
  if (capacity !== Math.floor(capacity) || capacity < 16 || capacity > 0x7ffe0000 - 256) throw new Error('capacity');
  return openContext(initializeChaCha, key, options, capacity, nonceFactory);
};

function initializeChaCha(key, options, capacity, nonceFactory, core) {
  var b = core.bytes, w = core.words;
  var backend = core.backend, useSimd = core.simd, dead = false, extended = !!nonceFactory;
  var io = require('./buffer.js')(b, w, capacity, 256, 65280), copyOut = io.copy;
  w[48] = 1;
  if (b[192] !== 1) throw new Error('little-endian host required');
  w[48] = 0; b.set(key);
  // The original XChaCha key survives per-message subkey derivation. These
  // eight words are outside the length block and inside the existing state.
  if (extended) b.set(key, 224);
  var prepareNonce = extended ? nonceFactory(b, w, core) : nonce12;
  function ready(n, output, needed) {
    if (dead) throw new Error('destroyed');
    if (n > capacity || output.length < needed) throw new Error('capacity');
  }
  function nonce12(nonce) {
    if (nonce.length !== 12) throw new Error('nonce length');
    b.set(nonce, 32);
  }
  function clear(p, n) { for (var i = p; i < p + n; i++) b[i] = 0; }
  function padded(n) {
    var end = Math.ceil(n / 16) * 16;
    clear(256 + n, end - n); core.u(256, end);
  }
  function begin(nonce, aad) {
    prepareNonce(nonce);
    if (backend === 'wasm') core.b();
    else { clear(64, 64); core.r(64, 64, 0); core.k(); }
    if (aad) hashInput(aad, aad.length);
  }
  function hashInput(input, n) {
    for (var pos = 0, take; pos < n; pos += take) {
      take = Math.min(io.size, n - pos); io.load(input, pos, take); padded(take);
    }
  }
  function crypt(input, output, n, counter, authenticate) {
    if (n > io.size) input = io.source(input, output, n);
    for (var pos = 0, take; pos < n; pos += take) {
      take = Math.min(io.size, n - pos); io.load(input, pos, take);
      if (authenticate && core.e) core.e(take, counter + pos / 64);
      else {
        core.r(256, take, counter + pos / 64);
        if (authenticate) padded(take);
      }
      copyOut(output, take, pos);
    }
    return n;
  }
  function finish(n, aad) {
    var a = aad ? aad.length : 0;
    w[48] = a; w[49] = Math.floor(a / 4294967296);
    w[50] = n; w[51] = Math.floor(n / 4294967296);
    core.u(192, 16); core.f();
  }
  return {
    /** Selected execution backend. @type {string} */
    backend: backend,
    /** Whether a SIMD Wasm kernel was selected at setup. @type {boolean} */
    simd: useSimd,
    /** Maximum plaintext/stream bytes per operation. @type {number} */
    capacity: capacity,
    /**
     * Encrypt or decrypt raw ChaCha20/XChaCha20. This operation provides no authentication.
     * @param {Uint8Array} nonce A unique nonce: 12 bytes for ChaCha20, 24 for XChaCha20.
     * @param {Uint8Array} input Raw bytes; arbitrary overlap with output is supported.
     * @param {Uint8Array} output Destination of at least input.length bytes.
     * @param {number} [counter=0] Initial unsigned 32-bit block counter. Counter wrap is rejected.
     * @returns {number} Bytes written.
     */
    xor: function (nonce, input, output, counter) {
      var n = input.length, c = counter === undefined ? 0 : counter;
      ready(n, output, n);
      if (c !== Math.floor(c) || c < 0 || c > 4294967295 || c + Math.ceil(n / 64) > 4294967296) throw new Error('counter');
      prepareNonce(nonce); return crypt(input, output, n, c, false);
    },
    /**
     * Encrypt ChaCha20-Poly1305 or XChaCha20-Poly1305 and append its 16-byte tag.
     * @param {Uint8Array} nonce A unique nonce: 12 bytes for ChaCha20, 24 for XChaCha20.
     * @param {Uint8Array} input Plaintext bytes.
     * @param {Uint8Array} output Destination of at least input.length + 16 bytes.
     * @param {Uint8Array} [aad] Additional authenticated bytes, empty by default.
     * @returns {number} Ciphertext and tag length.
     */
    encrypt: function (nonce, input, output, aad) {
      var n = input.length, i;
      ready(n, output, n + 16); begin(nonce, aad);
      crypt(input, output, n, 1, true); finish(n, aad);
      for (i = 0; i < 16; i++) output[n + i] = b[176 + i];
      return n + 16;
    },
    /**
     * Authenticate ChaCha20-Poly1305 or XChaCha20-Poly1305 before exposing plaintext.
     * @param {Uint8Array} nonce The encryption nonce: 12 bytes for ChaCha20, 24 for XChaCha20.
     * @param {Uint8Array} input Ciphertext followed by its 16-byte tag.
     * @param {Uint8Array} output Destination of at least input.length - 16 bytes.
     * @param {Uint8Array} [aad] Additional data matching encryption.
     * @returns {number} Plaintext length, or -1 on authentication failure with output untouched.
     */
    decrypt: function (nonce, input, output, aad) {
      var n = input.length - 16, i, bad = 0;
      ready(Math.max(n, 0), output, Math.max(n, 0));
      if (n < 0) return -1;
      begin(nonce, aad); hashInput(input, n); finish(n, aad);
      for (i = 0; i < 16; i++) bad |= input[n + i] ^ b[176 + i];
      if (bad) { clear(256, Math.min(n + 16, io.size)); return -1; }
      if (n <= io.size) { core.r(256, n, 1); return copyOut(output, n); }
      return crypt(input, output, n, 1, false);
    },
    /** Zero all context memory and disable subsequent calls. Safe to repeat. @returns {void} */
    destroy: function () {
      if (dead) return;
      if (typeof b.fill === 'function') {
        b.fill(0);
      } else {
        for (var i = 0; i < w.length; i++) w[i] = 0;
      }
      dead = true;
    }
  };
}
