'use strict';

var jsCore = require('./js.js');

/**
 * Prepare AES-XTS for storage data units; includes ciphertext stealing and no padding.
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
  // The shared inverse accelerator stores its expanded bitplanes at 74816.
  var DATA = useSimd ? 76736 : 9792, IV = 9184, T = 9200, INITIAL = 9232, S = 9248, nr = half / 4 + 6;
  var pages = Math.max(2, Math.ceil((DATA + capacity + 32) / 65536));
  function instance(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length > 4096) throw new Error('Wasm module size');
    return new WebAssembly.Instance(new WebAssembly.Module(bytes), { e: { m: memory } }).exports;
  }
  if (useWasm) {
    memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
    enc = instance(modules.aes); dec = instance(modules.inverse); buffer = memory.buffer;
    if (useSimd) inverseSimd = instance(modules.inverseSimd);
    core = { t: enc.t, k: enc.k, r: enc.r, d: inverseSimd ? runInverse : dec.r }; backend = 'wasm';
  } else {
    if (backend === 'wasm') throw new Error('Wasm modules required');
    var size = 65536; while (size < pages * 65536) size *= 2;
    buffer = new ArrayBuffer(size); core = jsCore(buffer); backend = 'js';
  }
  var b = new Uint8Array(buffer), w = new Uint32Array(buffer), payload = new Uint8Array(buffer, DATA, capacity);
  var tweakKey = new Uint8Array(buffer, 9280, 240), dataKey = new Uint8Array(buffer, 9520, 240);
  var expanded = new Uint8Array(buffer, 8704, 240), chunks = [];
  for (i = 0; i + 4096 <= capacity; i += 4096) chunks.push(new Uint8Array(buffer, DATA + i, 4096));
  w[S / 4] = 1; if (b[S] !== 1) throw new Error('little-endian host required'); w[S / 4] = 0;
  core.t(); if (dec) dec.t();
  b.set(key.subarray(half), 8704); core.k(half / 4); tweakKey.set(expanded);
  b.set(key.subarray(0, half), 8704); core.k(half / 4); dataKey.set(expanded); if (dec) dec.k(nr);
  if (inverseSimd) inverseSimd.k(nr);
  function runInverse(p, n, rounds) {
    if (n < 4096) { dec.r(p, n, rounds); return; }
    var body = n & ~127;
    inverseSimd.r(p, body, rounds);
    // CBC chaining survives into the scalar tail; whiten() cancels it below.
    if (body < n) dec.r(p + body, n - body, rounds);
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
  function whiten(p, n, original) {
    var a = w[T / 4], c = w[T / 4 + 1], d = w[T / 4 + 2], e = w[T / 4 + 3], j, q, h;
    var prev0 = 0, prev1 = 0, prev2 = 0, prev3 = 0;
    for (j = 0; j < n; j += 16) {
      q = (p + j) / 4;
      w[q] ^= a ^ prev0; w[q + 1] ^= c ^ prev1; w[q + 2] ^= d ^ prev2; w[q + 3] ^= e ^ prev3;
      if (original) {
        // CBC inverse XORs the preceding whitened ciphertext. Undo that XOR
        // from the unchanged external input, avoiding a second payload buffer.
        prev0 = (original[j] | original[j + 1] << 8 | original[j + 2] << 16 | original[j + 3] << 24) ^ a;
        prev1 = (original[j + 4] | original[j + 5] << 8 | original[j + 6] << 16 | original[j + 7] << 24) ^ c;
        prev2 = (original[j + 8] | original[j + 9] << 8 | original[j + 10] << 16 | original[j + 11] << 24) ^ d;
        prev3 = (original[j + 12] | original[j + 13] << 8 | original[j + 14] << 16 | original[j + 15] << 24) ^ e;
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
    var n = input.length, tail = n % 16, full = n - tail, body = decrypt && tail ? full - 16 : full, j, at = DATA + full - 16;
    if (dead) throw new Error('destroyed');
    if (n < 16 || n > capacity || output.length < n) throw new Error('XTS length');
    if (tweak.length !== 16) throw new Error('XTS tweak length');
    b.set(tweak, INITIAL); expanded.set(tweakKey); core.r(INITIAL, 16, nr, 0, 128); expanded.set(dataKey);
    b.set(input, DATA); move(T, INITIAL, 16); whiten(DATA, body);
    if (decrypt) { clear(IV, 16); core.d(DATA, body, nr); }
    else core.r(DATA, body, nr, 0, 128);
    move(T, INITIAL, 16); whiten(DATA, body, decrypt ? input : null);
    if (tail) {
      if (decrypt) {
        move(INITIAL, T, 16); next(); move(S, at, 16); one(S, true);
        for (j = 0; j < tail; j++) { b[at + j] = b[DATA + full + j]; b[DATA + full + j] = b[S + j]; }
        for (; j < 16; j++) b[at + j] = b[S + j];
        move(T, INITIAL, 16); one(at, true);
      } else {
        for (j = 0; j < tail; j++) { b[S + j] = b[DATA + full + j]; b[DATA + full + j] = b[at + j]; }
        for (; j < 16; j++) b[S + j] = b[at + j];
        one(S, false); move(at, S, 16);
      }
    }
    if (n === capacity) output.set(payload);
    else {
      for (j = 0; j + 4096 <= n; j += 4096) output.set(chunks[j / 4096], j);
      for (; j < n; j++) output[j] = b[DATA + j];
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
