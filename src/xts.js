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
  var backend = options.backend || 'auto', modules = options.modules, memory, buffer, enc, dec, core, inverseSimd, dead = false;
  if (backend !== 'auto' && backend !== 'wasm' && backend !== 'js') throw new Error('backend');
  var useWasm = backend !== 'js' && modules && typeof WebAssembly === 'object';
  var useSimd = false;
  if (useWasm && modules.inverseSimd) {
    if (!(modules.inverseSimd instanceof Uint8Array) || modules.inverseSimd.length > 4096) throw new Error('Wasm module size');
    useSimd = typeof WebAssembly.validate === 'function' && WebAssembly.validate(modules.inverseSimd);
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
    core = { t: enc.t, k: enc.k, r: enc.r, d: runInverse }; backend = 'wasm';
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
  function runInverse(p, n, rounds) {
    if (!inverseSimd || n < 4096) { dec.r(p, n, rounds, 1); return; }
    var body = n & ~127;
    inverseSimd.r(p, body, rounds, 1);
    // ECB blocks are independent; scalar AES handles the incomplete batch.
    if (body < n) dec.r(p + body, n - body, rounds, 1);
  }
  function clear(p, n) { for (var j = p; j < p + n; j++) b[j] = 0; }
  function move(to, from, n) { for (var j = 0; j < n; j++) b[to + j] = b[from + j]; }
  function block(p, decrypt) {
    if (decrypt) { clear(IV, 16); core.d(p, 16, nr); }
    else core.r(p, 16, nr, 0, 128);
  }
  function next() {
    var a = w[T / 4], c = w[T / 4 + 1], d = w[T / 4 + 2], e = w[T / 4 + 3];
    w[T / 4] = (a << 1) ^ ((e >>> 31) * 135); w[T / 4 + 1] = (c << 1) | (a >>> 31);
    w[T / 4 + 2] = (d << 1) | (c >>> 31); w[T / 4 + 3] = (e << 1) | (d >>> 31);
  }
  function whiten(p, n, original, offset) {
    var a = w[T / 4], c = w[T / 4 + 1], d = w[T / 4 + 2], e = w[T / 4 + 3], j, q, h, at;
    var prev0 = 0, prev1 = 0, prev2 = 0, prev3 = 0;
    for (j = 0; j < n; j += 16) {
      q = (p + j) / 4;
      w[q] ^= a ^ prev0; w[q + 1] ^= c ^ prev1; w[q + 2] ^= d ^ prev2; w[q + 3] ^= e ^ prev3;
      if (original) {
        // CBC inverse XORs the preceding whitened ciphertext. Undo that XOR
        // from the unchanged external input, avoiding a second payload buffer.
        at = offset + j;
        prev0 = (original[at] | original[at + 1] << 8 | original[at + 2] << 16 | original[at + 3] << 24) ^ a;
        prev1 = (original[at + 4] | original[at + 5] << 8 | original[at + 6] << 16 | original[at + 7] << 24) ^ c;
        prev2 = (original[at + 8] | original[at + 9] << 8 | original[at + 10] << 16 | original[at + 11] << 24) ^ d;
        prev3 = (original[at + 12] | original[at + 13] << 8 | original[at + 14] << 16 | original[at + 15] << 24) ^ e;
      }
      h = e >>> 31; e = (e << 1) | (d >>> 31); d = (d << 1) | (c >>> 31);
      c = (c << 1) | (a >>> 31); a = (a << 1) ^ (h * 135);
    }
    w[T / 4] = a; w[T / 4 + 1] = c; w[T / 4 + 2] = d; w[T / 4 + 3] = e;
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
      move(INITIAL, T, 16); whiten(DATA, take);
      if (decrypt) { clear(IV, 16); core.d(DATA, take, nr); }
      else core.r(DATA, take, nr, 0, 128);
      move(T, INITIAL, 16); whiten(DATA, take, decrypt && backend === 'js' ? input : null, pos); io.copy(output, take, pos);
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
    /** Whether SIMD decryption was selected at setup. @type {boolean} */
    simd: useSimd,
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
    destroy: function () { clear(0, b.length); dead = true; }
  };
};
