'use strict';

var jsCore = require('./chacha-js.js');

/**
 * Prepare an IETF ChaCha20 key and its ChaCha20-Poly1305 AEAD operations.
 * Setup is synchronous; cipher calls use fixed storage and caller-owned outputs.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./index').ChaCha20Options} [options] Backend, modules and capacity.
 * @returns {import('./index').ChaCha20} Reusable context; destroy after use.
 */
module.exports = function createChaCha20(key, options) {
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
  var pages = Math.ceil((256 + capacity + 16) / 65536), buffer, core, memory, dead = false;
  if (useWasm) {
    if (!(modules.chacha instanceof Uint8Array) || modules.chacha.byteLength > 4096) throw new Error('Wasm module size');
    memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
    core = new WebAssembly.Instance(new WebAssembly.Module(modules.chacha), { e: { m: memory } }).exports;
    if (useSimd) {
      var scalar = core, accelerated = new WebAssembly.Instance(new WebAssembly.Module(simdBytes), { e: { m: memory } }).exports;
      core = { r: function (p, n, counter) {
        if (n < 4096) scalar.r(p, n, counter);
        else accelerated.r(p, n, counter);
      }, k: scalar.k, u: scalar.u, f: scalar.f };
    }
    buffer = memory.buffer; backend = 'wasm';
  } else {
    if (backend === 'wasm') throw new Error('Wasm modules required');
    buffer = new ArrayBuffer(pages * 65536); core = jsCore(buffer); backend = 'js';
  }
  var b = new Uint8Array(buffer), w = new Uint32Array(buffer);
  var payload = new Uint8Array(buffer, 256, capacity), chunks = [], at;
  for (at = 0; at + 4096 <= capacity; at += 4096) chunks.push(new Uint8Array(buffer, 256 + at, 4096));
  w[48] = 1;
  if (b[192] !== 1) throw new Error('little-endian host required');
  w[48] = 0; b.set(key);
  function ready(n, output, needed) {
    if (dead) throw new Error('destroyed');
    if (n > capacity || output.length < needed) throw new Error('capacity');
  }
  function nonce12(nonce) {
    if (nonce.length !== 12) throw new Error('nonce length');
    b.set(nonce, 32);
  }
  function clear(p, n) { for (var i = p; i < p + n; i++) b[i] = 0; }
  function copyOut(output, n) {
    var i = 0;
    if (n === capacity) { output.set(payload); return n; }
    for (; i + 4096 <= n; i += 4096) output.set(chunks[i / 4096], i);
    for (; i < n; i++) output[i] = b[256 + i];
    return n;
  }
  function padded(n) {
    var end = Math.ceil(n / 16) * 16;
    clear(256 + n, end - n); core.u(256, end);
  }
  function begin(nonce, aad) {
    nonce12(nonce); clear(64, 64); core.r(64, 64, 0); core.k();
    if (!aad) return;
    var chunk = capacity - capacity % 16, pos, n, i;
    for (pos = 0; pos < aad.length; pos += chunk) {
      n = Math.min(chunk, aad.length - pos);
      for (i = 0; i < n; i++) b[256 + i] = aad[pos + i];
      padded(n);
    }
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
     * Encrypt or decrypt raw IETF ChaCha20. This operation provides no authentication.
     * @param {Uint8Array} nonce A 12-byte nonce, unique for this key and message.
     * @param {Uint8Array} input Raw bytes; arbitrary overlap with output is supported.
     * @param {Uint8Array} output Destination of at least input.length bytes.
     * @param {number} [counter=0] Initial unsigned 32-bit block counter. Counter wrap is rejected.
     * @returns {number} Bytes written.
     */
    xor: function (nonce, input, output, counter) {
      var n = input.length, c = counter === undefined ? 0 : counter;
      ready(n, output, n);
      if (c !== Math.floor(c) || c < 0 || c > 4294967295 || c + Math.ceil(n / 64) > 4294967296) throw new Error('counter');
      nonce12(nonce); b.set(input, 256); core.r(256, n, c);
      return copyOut(output, n);
    },
    /**
     * Encrypt RFC 8439 ChaCha20-Poly1305 and append its 16-byte tag.
     * @param {Uint8Array} nonce A unique 12-byte nonce. Never reuse a nonce with this key.
     * @param {Uint8Array} input Plaintext bytes.
     * @param {Uint8Array} output Destination of at least input.length + 16 bytes.
     * @param {Uint8Array} [aad] Additional authenticated bytes, empty by default.
     * @returns {number} Ciphertext and tag length.
     */
    encrypt: function (nonce, input, output, aad) {
      var n = input.length, i;
      ready(n, output, n + 16); begin(nonce, aad);
      b.set(input, 256); core.r(256, n, 1); padded(n); finish(n, aad);
      copyOut(output, n);
      for (i = 0; i < 16; i++) output[n + i] = b[176 + i];
      return n + 16;
    },
    /**
     * Authenticate ChaCha20-Poly1305 before decrypting or exposing plaintext.
     * @param {Uint8Array} nonce The 12-byte nonce used for encryption.
     * @param {Uint8Array} input Ciphertext followed by its 16-byte tag.
     * @param {Uint8Array} output Destination of at least input.length - 16 bytes.
     * @param {Uint8Array} [aad] Additional data matching encryption.
     * @returns {number} Plaintext length, or -1 on authentication failure with output untouched.
     */
    decrypt: function (nonce, input, output, aad) {
      var n = input.length - 16, i, bad = 0;
      ready(Math.max(n, 0), output, Math.max(n, 0));
      if (n < 0) return -1;
      begin(nonce, aad); b.set(input, 256); padded(n); finish(n, aad);
      for (i = 0; i < 16; i++) bad |= input[n + i] ^ b[176 + i];
      if (bad) { clear(256, n + 16); return -1; }
      core.r(256, n, 1);
      return copyOut(output, n);
    },
    /** Zero all context memory and disable subsequent calls. Safe to repeat. @returns {void} */
    destroy: function () { clear(0, b.length); dead = true; }
  };
};
