'use strict';

var jsCore = require('./salsa-js.js');

/** @internal Shared explicit setup for Salsa20 and XSalsa20/secretbox. */
module.exports = function (key, options, extended) {
  options = options || {};
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error('Salsa20 key length');
  var capacity = options.capacity === undefined ? 65536 : options.capacity;
  if (capacity !== Math.floor(capacity) || capacity < 16 || capacity > 0x7ffe0000 - 352) throw new Error('capacity');
  var backend = options.backend || 'auto', modules = options.modules, core, memory, buffer, dead = false;
  if (backend !== 'auto' && backend !== 'wasm' && backend !== 'js') throw new Error('backend');
  var useSimd = false;
  var pages = Math.ceil((288 + capacity + 64) / 65536);
  if (backend !== 'js' && modules && typeof WebAssembly === 'object') {
    if (!(modules.salsa instanceof Uint8Array) || modules.salsa.length > 4096) throw new Error('Wasm module size');
    memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
    core = new WebAssembly.Instance(new WebAssembly.Module(modules.salsa), { e: { m: memory } }).exports;
    if (modules.salsaSimd) {
      if (!(modules.salsaSimd instanceof Uint8Array) || modules.salsaSimd.length > 4096) throw new Error('Wasm module size');
      useSimd = typeof WebAssembly.validate === 'function' && WebAssembly.validate(modules.salsaSimd);
      if (useSimd) {
        var scalar = core, accelerated = new WebAssembly.Instance(new WebAssembly.Module(modules.salsaSimd), { e: { m: memory } }).exports;
        core = { r: function (p, n, low, high) {
          if (n < 4096) { scalar.r(p, n, low, high); return; }
          var body = n - n % 256, nextLow = low + body / 64;
          accelerated.r(p, body, low, high);
          if (body < n) scalar.r(p + body, n - body, nextLow >>> 0, (high + Math.floor(nextLow / 4294967296)) >>> 0);
        }, k: scalar.k, u: scalar.u, f: scalar.f };
      }
    }
    buffer = memory.buffer; backend = 'wasm';
  } else {
    if (backend === 'wasm') throw new Error('Wasm modules required');
    buffer = new ArrayBuffer(pages * 65536); core = jsCore(buffer); backend = 'js';
  }
  var b = new Uint8Array(buffer), w = new Uint32Array(buffer), payload = new Uint8Array(buffer, 288, capacity);
  var chunks = [], i;
  for (i = 0; i + 4096 <= capacity; i += 4096) chunks.push(new Uint8Array(buffer, 288 + i, 4096));
  w[48] = 1;
  if (b[192] !== 1) throw new Error('little-endian host required');
  w[48] = 0; b.set(key); if (extended) b.set(key, 224);
  function clear(p, n) { for (var i = p; i < p + n; i++) b[i] = 0; }
  function ready(n, output, needed) {
    if (dead) throw new Error('destroyed');
    if (n > capacity || output.length < needed) throw new Error('capacity');
  }
  function nonce(n) {
    if (n.length !== (extended ? 24 : 8)) throw new Error('nonce length');
    if (!extended) { b.set(n, 32); return; }
    var i, low, high;
    for (i = 0; i < 8; i++) w[i] = w[56 + i];
    for (i = 0; i < 16; i++) b[32 + i] = n[i];
    low = w[10]; high = w[11]; clear(64, 64); core.r(64, 64, low, high);
    w[0] = w[16] - 0x61707865; w[1] = w[21] - 0x3320646e;
    w[2] = w[26] - 0x79622d32; w[3] = w[31] - 0x6b206574;
    w[4] = w[22] - w[8]; w[5] = w[23] - w[9];
    w[6] = w[24] - low; w[7] = w[25] - high;
    for (i = 0; i < 8; i++) b[32 + i] = n[16 + i];
    clear(64, 64);
  }
  function copy(output, n, offset) {
    var i = 0;
    if (n === capacity) { output.set(payload, offset); return; }
    for (; i + 4096 <= n; i += 4096) output.set(chunks[i / 4096], offset + i);
    for (; i < n; i++) output[offset + i] = b[288 + i];
  }
  function auth(n) {
    var full = n - n % 16, rem = n % 16;
    core.u(288, full);
    if (rem) { clear(288 + n, 16 - rem); b[288 + n] = 1; core.u(288 + full, rem, true); }
    core.f();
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
      nonce(iv); b.set(input, 288); core.r(288, n, low, high); copy(output, n, 0); return n;
    },
    /** Erase all fixed storage and permanently disable operations. Safe to repeat. @returns {void} */
    destroy: function () { clear(0, b.length); dead = true; }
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
      ready(n, output, n + 16); nonce(iv); clear(256, 32); b.set(input, 288);
      core.r(256, n + 32, 0, 0);
      for (i = 0; i < 32; i++) b[64 + i] = b[256 + i];
      clear(256, 32); core.k(); auth(n); copy(output, n, 16);
      for (i = 0; i < 16; i++) output[i] = b[176 + i];
      clear(64, 128); return n + 16;
    };
    /**
     * Authenticate NaCl/libsodium secretbox before exposing plaintext. No AAD.
     * @param {Uint8Array} iv The encryption nonce, 24 bytes.
     * @param {Uint8Array} input A 16-byte tag followed by ciphertext.
     * @param {Uint8Array} output Destination of at least input.length - 16 bytes.
     * @returns {number} Plaintext length, or -1 on invalid authentication with output untouched.
     */
    context.decrypt = function (iv, input, output) {
      var n = input.length - 16, i, bad = 0;
      ready(Math.max(n, 0), output, Math.max(n, 0)); if (n < 0) return -1;
      nonce(iv); clear(64, 64); core.r(64, 64, 0, 0); core.k();
      b.set(input, 272); auth(n);
      for (i = 0; i < 16; i++) bad |= input[i] ^ b[176 + i];
      clear(64, 128);
      if (bad) { clear(256, n + 32); return -1; }
      clear(256, 32); core.r(256, n + 32, 0, 0); clear(256, 32);
      copy(output, n, 0); return n;
    };
  }
  return context;
};
