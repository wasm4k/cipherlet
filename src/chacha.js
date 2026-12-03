'use strict';

var jsCore = require('./chacha-js.js');

/**
 * Prepare an IETF ChaCha20 key and its ChaCha20-Poly1305 AEAD operations.
 * Setup allocates one fixed 64 KiB page; calls use a bounded window and caller-owned outputs.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./index').ChaCha20Options} [options] Backend, modules and capacity.
 * @returns {import('./index').ChaCha20} Reusable context; destroy after use.
 */
module.exports = function createChaCha20(key, options, extended) {
  options = options || {};
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('ChaCha20 key length');
  var capacity = options.capacity === undefined ? 65536 : options.capacity;
  if (capacity !== Math.floor(capacity) || capacity < 16 || capacity > 0x7ffe0000 - 256) throw new Error('capacity');
  var backend = options.backend || 'auto', modules = options.modules;
  if (backend !== 'auto' && backend !== 'wasm' && backend !== 'js') throw new Error('backend');
  var useWasm = backend !== 'js' && modules && typeof WebAssembly === 'object';
  var simdBytes = modules && modules.chachaSimd, useSimd = false;
  if (useWasm && simdBytes) {
    if (!(simdBytes instanceof Uint8Array) || simdBytes.byteLength > 4096) throw new Error('Wasm module size');
    useSimd = typeof WebAssembly.validate === 'function' && WebAssembly.validate(simdBytes);
  }
  var buffer, core, memory, dead = false;
  if (useWasm) {
    if (!(modules.chacha instanceof Uint8Array) || modules.chacha.byteLength > 4096) throw new Error('Wasm module size');
    memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
    core = new WebAssembly.Instance(new WebAssembly.Module(modules.chacha), { e: { m: memory } }).exports;
    if (useSimd) {
      var scalar = core, accelerated = new WebAssembly.Instance(new WebAssembly.Module(simdBytes), { e: { m: memory } }).exports;
      core = { r: function (p, n, counter) {
        if (n < 256) scalar.r(p, n, counter);
        else accelerated.r(p, n, counter);
      }, k: scalar.k, u: scalar.u, f: scalar.f, h: scalar.h, b: scalar.b };
    }
    buffer = memory.buffer; backend = 'wasm';
  } else {
    if (backend === 'wasm') throw new Error('Wasm modules required');
    buffer = new ArrayBuffer(65536); core = jsCore(buffer); backend = 'js';
  }
  var b = new Uint8Array(buffer), w = new Uint32Array(buffer);
  var io = require('./buffer.js')(buffer, capacity, 256, 65280), copyOut = io.copy;
  w[48] = 1;
  if (b[192] !== 1) throw new Error('little-endian host required');
  w[48] = 0; b.set(key);
  // The original XChaCha key survives per-message subkey derivation. These
  // eight words are outside the length block and inside the existing state.
  if (extended) b.set(key, 224);
  var prepareNonce = extended ? (backend === 'wasm' ? nonce24Wasm : nonce24) : nonce12;
  function ready(n, output, needed) {
    if (dead) throw new Error('destroyed');
    if (n > capacity || output.length < needed) throw new Error('capacity');
  }
  function nonce12(nonce) {
    if (nonce.length !== 12) throw new Error('nonce length');
    b.set(nonce, 32);
  }
  function nonce24Wasm(nonce) {
    if (nonce.length !== 24) throw new Error('nonce length');
    b.set(nonce, 32); core.h();
  }
  function nonce24(nonce) {
    if (nonce.length !== 24) throw new Error('nonce length');
    var i, counter = (nonce[0] | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24)) >>> 0;
    for (i = 0; i < 8; i++) w[i] = w[56 + i];
    for (i = 0; i < 12; i++) b[32 + i] = nonce[4 + i];
    clear(64, 64); core.r(64, 64, counter);
    // HChaCha omits feed-forward. Subtract the original first/last rows
    // from a zero-input ChaCha block, reusing the audited scalar core.
    w[0] = w[16] - 0x61707865; w[1] = w[17] - 0x3320646e;
    w[2] = w[18] - 0x79622d32; w[3] = w[19] - 0x6b206574;
    w[4] = w[28] - counter; w[5] = w[29] - w[8];
    w[6] = w[30] - w[9]; w[7] = w[31] - w[10];
    w[8] = 0;
    for (i = 0; i < 8; i++) b[36 + i] = nonce[16 + i];
    clear(64, 64);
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
      core.r(256, take, counter + pos / 64);
      if (authenticate) padded(take);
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
    /** Whether the optional SIMD stream accelerator was selected at setup. @type {boolean} */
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
      if (typeof b.fill === 'function') {
        b.fill(0);
      } else {
        for (var i = 0; i < w.length; i++) w[i] = 0;
      }
      dead = true;
    }
  };
};
