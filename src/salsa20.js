'use strict';

var openContext = require('./context.js');
var isUint8Array = require('./typed-array.js');

/**
 * Prepare Salsa20/20 with a 32-byte key and 8-byte nonces in one fixed 64 KiB page.
 * @param {Uint8Array} key Key copied during synchronous setup.
 * @param {import('./salsa20').Salsa20Options} options Fixed capacity and backend modules.
 * @returns {import('./salsa20').Salsa20} Reusable raw stream context.
 */
exports.createSalsa20 = function (key, options, nonceFactory) {
  options = options || {};
  if (!isUint8Array(key) || key.length !== 32) throw new Error('Salsa20 key length');
  var capacity = options.capacity === undefined ? 65536 : options.capacity;
  if (capacity !== Math.floor(capacity) || capacity < 16 || capacity > 0x7ffe0000 - 352) throw new Error('capacity');
  return openContext(initializeSalsa, key, options, capacity, nonceFactory);
};

function initializeSalsa(key, options, capacity, nonceFactory, core) {
  var b = core.bytes, w = core.words;
  var backend = core.backend, useSimd = core.simd, dead = false, extended = !!nonceFactory;
  var stream = core.r;
  // Align each private stream window to four complete SIMD batches. Secretbox
  // adds its 32-byte key prefix to the first payload window to fill this size.
  var io = require('./buffer.js')(b, w, capacity, 288, 65024);
  w[48] = 1;
  if (b[192] !== 1) throw new Error('little-endian host required');
  w[48] = 0; b.set(key); if (extended) b.set(key, 224);
  var prepareNonce = extended ? nonceFactory(b, w, core) : nonce;
  // The consumed one-time key, accumulator and tag occupy aligned words.
  function eraseAuth() {
    if (backend === 'wasm') core.z();
    else for (var i = 16; i < 48; i++) w[i] = 0;
  }
  function clear(p, n) { for (var i = p; i < p + n; i++) b[i] = 0; }
  function ready(n, output, needed) {
    if (dead) throw new Error('destroyed');
    if (n > capacity || output.length < needed) throw new Error('capacity');
  }
  function nonce(n) {
    if (n.length !== 8) throw new Error('nonce length');
    b.set(n, 32);
  }
  function load(input, pos, n) {
    if (pos === 16 && input.length <= io.size + 16) b.set(input, 272);
    else io.load(input, pos, n);
  }
  function auth(n) {
    var full = n - n % 16, rem = n % 16;
    core.u(288, full);
    if (rem) { clear(288 + n, 16 - rem); b[288 + n] = 1; core.u(288 + full, rem, true); }
  }
  function crypt(input, output, n, low, high, from, to, secret, authenticate) {
    if (n > io.size && io.shift(input, output, n, from, to)) { input = output; from = to; }
    var pos = 0, take, nextLow, i;
    if (secret) {
      // Secretbox reserves the first 32 stream bytes for the Poly1305 key.
      // Finish the first window at a block boundary before advancing the counter.
      take = Math.min(n, n > io.size ? io.size - 32 : io.size);
      load(input, from, take); clear(256, 32);
      if (authenticate && core.e) core.e(take, 0);
      else {
        stream(256, take + 32, 0, 0);
        if (authenticate && backend === 'wasm') core.c();
        else if (authenticate) {
          for (i = 0; i < 32; i++) b[64 + i] = b[256 + i];
          core.k();
        }
        if (!authenticate || backend !== 'wasm') clear(256, 32);
        if (authenticate) auth(take);
      }
      io.copy(output, take, to); pos = take;
    }
    for (; pos < n; pos += take) {
      take = Math.min(io.size, n - pos); load(input, from + pos, take);
      nextLow = low + (pos + (secret ? 32 : 0)) / 64;
      if (authenticate && core.e) core.e(take, nextLow);
      else {
        stream(288, take, nextLow >>> 0, (high + Math.floor(nextLow / 4294967296)) >>> 0);
        if (authenticate) auth(take);
      }
      io.copy(output, take, to + pos);
    }
    return n;
  }
  var context = {
    /** Selected execution backend. @type {string} */
    backend: backend,
    /** Whether the optional four-block SIMD stream accelerator was selected. @type {boolean} */
    simd: useSimd,
    /** Maximum input bytes per operation. @type {number} */
    capacity: capacity,
    /**
     * XOR Salsa20 or XSalsa20; provides no authentication.
     * @param {Uint8Array} iv Unique 8-byte Salsa nonce or 24-byte XSalsa nonce.
     * @param {Uint8Array} input Raw bytes; arbitrary input/output overlap is supported.
     * @param {Uint8Array} output Destination of at least input.length bytes.
     * @param {number} [counterLow=0] Low unsigned 32 bits of the initial block counter.
     * @param {number} [counterHigh=0] High unsigned 32 bits; 64-bit wrap is rejected.
     * @returns {number} Bytes written.
     */
    xor: function (iv, input, output, counterLow, counterHigh) {
      var low = counterLow === undefined ? 0 : counterLow, high = counterHigh === undefined ? 0 : counterHigh, n = input.length;
      ready(n, output, n);
      if (low !== (low >>> 0) || high !== (high >>> 0) ||
          (high === 4294967295 && low + Math.ceil(n / 64) > 4294967296)) throw new Error('counter');
      prepareNonce(iv);
      if (n <= io.size) {
        b.set(input, 288);
        stream(288, n, low, high);
        return io.copy(output, n);
      }
      return crypt(input, output, n, low, high, 0, 0, false, false);
    },
    /** Erase all fixed storage and permanently disable operations. Safe to repeat. @returns {void} */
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
  if (extended) {
    /**
     * Encrypt NaCl/libsodium secretbox, prepending its 16-byte Poly1305 tag. No AAD.
     * @param {Uint8Array} iv Unique 24-byte nonce.
     * @param {Uint8Array} input Plaintext bytes.
     * @param {Uint8Array} output Destination of at least input.length + 16 bytes.
     * @returns {number} Tag plus ciphertext length.
     */
    context.encrypt = function (iv, input, output) {
      var n = input.length, i;
      ready(n, output, n + 16); prepareNonce(iv);
      crypt(input, output, n, 0, 0, 0, 16, true, true); core.f();
      for (i = 0; i < 16; i++) output[i] = b[176 + i];
      eraseAuth(); return n + 16;
    };
    /**
     * Authenticate NaCl/libsodium secretbox before exposing plaintext. No AAD.
     * @param {Uint8Array} iv The encryption nonce, 24 bytes.
     * @param {Uint8Array} input A 16-byte tag followed by ciphertext.
     * @param {Uint8Array} output Destination of at least input.length - 16 bytes.
     * @returns {number} Plaintext length, or -1 on invalid authentication with output untouched.
     */
    context.decrypt = function (iv, input, output) {
      var n = input.length - 16, i, bad = 0, pos, take;
      ready(Math.max(n, 0), output, Math.max(n, 0)); if (n < 0) return -1;
      prepareNonce(iv);
      if (backend === 'wasm') core.b();
      else { clear(64, 64); stream(64, 64, 0, 0); core.k(); }
      for (pos = 0; pos < n; pos += take) {
        take = Math.min(io.size, n - pos); load(input, 16 + pos, take); auth(take);
      }
      core.f();
      for (i = 0; i < 16; i++) bad |= input[i] ^ b[176 + i];
      eraseAuth();
      if (bad) { clear(256, Math.min(n + 32, 65536 - 256)); return -1; }
      if (n <= io.size) {
        clear(256, 32); stream(256, n + 32, 0, 0); clear(256, 32);
        return io.copy(output, n, 0);
      }
      return crypt(input, output, n, 0, 0, 16, 0, true, false);
    };
  }
  return context;
}
