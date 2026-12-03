'use strict';

var jsCore = require('./js.js');

/**
 * Prepare AES-XTS in one fixed 64 KiB page; includes ciphertext stealing and no padding.
 * @param {Uint8Array} key A 32- or 64-byte key: data key followed by a distinct tweak key.
 * @param {import('./index').AESXTSOptions} [options] Backend, fixed capacity and AES modules.
 * @returns {import('./index').AESXTS} Synchronous storage cipher; provides no authentication.
 */
module.exports = function (key, options) {
  options = options || {};
  if (!(key instanceof Uint8Array) || (key.length !== 32 && key.length !== 64)) throw new Error('XTS key length');
  var half = key.length / 2, different = 0, i;
  for (i = 0; i < half; i++) different |= key[i] ^ key[half + i];
  if (!different) throw new Error('XTS key halves must differ');
  var capacity = options.capacity === undefined ? 65536 : options.capacity;
  if (capacity !== Math.floor(capacity) || capacity < 16 || capacity > 16777216) throw new Error('capacity');
  var backend = options.backend || 'auto', modules = options.modules, memory, buffer, enc, dec, core, inverseSimd, forwardSimd, dead = false;
  if (backend !== 'auto' && backend !== 'wasm' && backend !== 'js') throw new Error('backend');
  var useWasm = backend !== 'js' && modules && typeof WebAssembly === 'object';
  var useSimd = false, useForward = false;
  if (useWasm && modules.inverseSimd) {
    if (!(modules.inverseSimd instanceof Uint8Array) || modules.inverseSimd.length > 4096) throw new Error('Wasm module size');
    useSimd = typeof WebAssembly.validate === 'function' && WebAssembly.validate(modules.inverseSimd);
  }
  if (useWasm && modules.forwardSimd) {
    if (!(modules.forwardSimd instanceof Uint8Array) || modules.forwardSimd.length > 4096) throw new Error('Wasm module size');
    useForward = typeof WebAssembly.validate === 'function' && WebAssembly.validate(modules.forwardSimd);
  }
  var DATA = 11712, IV = 9184, T = 9200, INITIAL = 9232, S = 9248, nr = half / 4 + 6;
  function instance(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length > 4096) throw new Error('Wasm module size');
    return new WebAssembly.Instance(new WebAssembly.Module(bytes), { e: { m: memory } }).exports;
  }
  if (useWasm) {
    memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
    enc = instance(modules.aes); dec = instance(modules.inverse); buffer = memory.buffer;
    if (useSimd) inverseSimd = instance(modules.inverseSimd);
    if (useForward) forwardSimd = instance(modules.forwardSimd);
    core = { t: enc.t, k: enc.k, r: runForward, x: enc.x, d: runInverse }; backend = 'wasm';
  } else {
    if (backend === 'wasm') throw new Error('Wasm modules required');
    buffer = new ArrayBuffer(65536); core = jsCore(buffer); backend = 'js';
  }
  var b = new Uint8Array(buffer), w = new Uint32Array(buffer), io = require('./buffer.js')(buffer, capacity, DATA, 53248);
  var tweakKey = new Uint8Array(buffer, 9280, 240), dataKey = new Uint8Array(buffer, 9520, 240);
  var expanded = new Uint8Array(buffer, 8704, 240);
  w[S / 4] = 1; if (b[S] !== 1) throw new Error('little-endian host required'); w[S / 4] = 0;
  core.t(); if (dec) dec.t();
  b.set(key.subarray(half), 8704); core.k(half / 4); tweakKey.set(expanded);
  b.set(key.subarray(0, half), 8704); core.k(half / 4); dataKey.set(expanded); if (dec) dec.k(nr);
  if (inverseSimd) inverseSimd.k(nr);
  else if (forwardSimd) forwardSimd.k(nr);
  function runForward(p, n, rounds) {
    if (!forwardSimd || n < 256) { enc.r(p, n, rounds, 0); return; }
    var body = n & ~127;
    forwardSimd.r(p, body, rounds);
    if (body < n) enc.r(p + body, n - body, rounds, 0);
  }
  function runInverse(p, n, rounds) {
    if (!inverseSimd || n < 256) { dec.r(p, n, rounds, 1); return; }
    var body = n & ~127;
    inverseSimd.r(p, body, rounds, 1);
    // ECB blocks are independent; scalar AES handles the incomplete batch.
    if (body < n) dec.r(p + body, n - body, rounds, 1);
  }
  function clear(p, n) { for (var j = p; j < p + n; j++) b[j] = 0; }
  function move(to, from, n) { for (var j = 0; j < n; j++) b[to + j] = b[from + j]; }
  function block(p, decrypt) {
    if (decrypt) { clear(IV, 16); core.d(p, 16, nr, 1); }
    else core.r(p, 16, nr, 0, 128);
  }
  function next() {
    var a = w[T / 4], c = w[T / 4 + 1], d = w[T / 4 + 2], e = w[T / 4 + 3];
    w[T / 4] = (a << 1) ^ ((e >>> 31) * 135); w[T / 4 + 1] = (c << 1) | (a >>> 31);
    w[T / 4 + 2] = (d << 1) | (c >>> 31); w[T / 4 + 3] = (e << 1) | (d >>> 31);
  }
  function one(p, decrypt) {
    var j; for (j = 0; j < 4; j++) w[p / 4 + j] ^= w[T / 4 + j];
    block(p, decrypt);
    for (j = 0; j < 4; j++) w[p / 4 + j] ^= w[T / 4 + j];
  }
  function run(tweak, input, output, decrypt) {
    var n = input.length, tail = n % 16, full = n - tail, body = tail ? full - 16 : full, j, pos, take;
    if (dead) throw new Error('destroyed');
    if (n < 16 || n > capacity || output.length < n) throw new Error('XTS length');
    if (tweak.length !== 16) throw new Error('XTS tweak length');
    b.set(tweak, T); expanded.set(tweakKey); core.r(T, 16, nr, 0, 128); expanded.set(dataKey);
    input = io.source(input, output, n);
    for (pos = 0; pos < body; pos += take) {
      take = Math.min(io.size, body - pos); io.load(input, pos, take);
      move(INITIAL, T, 16); core.x(DATA, take);
      if (decrypt) { clear(IV, 16); core.d(DATA, take, nr, 1); }
      else core.r(DATA, take, nr, 0, 128);
      move(T, INITIAL, 16); core.x(DATA, take); io.copy(output, take, pos);
    }
    if (tail) {
      io.load(input, body, 16 + tail);
      if (decrypt) {
        move(INITIAL, T, 16); next(); move(S, DATA, 16); one(S, true);
        for (j = 0; j < tail; j++) { b[DATA + j] = b[DATA + 16 + j]; b[DATA + 16 + j] = b[S + j]; }
        for (; j < 16; j++) b[DATA + j] = b[S + j];
        move(T, INITIAL, 16); one(DATA, true);
      } else {
        one(DATA, false); next();
        for (j = 0; j < tail; j++) { b[S + j] = b[DATA + 16 + j]; b[DATA + 16 + j] = b[DATA + j]; }
        for (; j < 16; j++) b[S + j] = b[DATA + j];
        one(S, false); move(DATA, S, 16);
      }
      io.copy(output, 16 + tail, body);
    }
    return n;
  }
  return {
    /** Selected execution backend. @type {string} */
    backend: backend,
    /** Whether SIMD encryption or decryption was selected at setup. @type {boolean} */
    simd: useSimd || useForward,
    /** Maximum bytes in a storage data unit, at most 16 MiB. @type {number} */
    capacity: capacity,
    /**
     * Encrypt one storage data unit, including a final partial block through ciphertext stealing.
     * @param {Uint8Array} tweak Raw 16-byte data-unit identifier, encoded by the caller.
     * @param {Uint8Array} input At least 16 bytes, bounded by capacity.
     * @param {Uint8Array} output Destination of at least input.length bytes; arbitrary overlap is supported.
     * @returns {number} Bytes written, exactly input.length. XTS does not authenticate data.
     */
    encrypt: function (tweak, input, output) { return run(tweak, input, output, false); },
    /**
     * Decrypt one storage data unit. XTS cannot detect tampering or an incorrect tweak.
     * @param {Uint8Array} tweak The original raw 16-byte data-unit identifier.
     * @param {Uint8Array} input At least 16 ciphertext bytes, bounded by capacity.
     * @param {Uint8Array} output Destination of at least input.length bytes; arbitrary overlap is supported.
     * @returns {number} Bytes written, exactly input.length.
     */
    decrypt: function (tweak, input, output) { return run(tweak, input, output, true); },
    /** Erase both keys and all fixed storage; permanently disable calls. Safe to repeat. @returns {void} */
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
