'use strict';

var openContext = require('./context.js');
var isUint8Array = require('./typed-array.js');

/**
 * Prepare AES-XTS in one fixed 64 KiB page; includes ciphertext stealing and no padding.
 * @param {Uint8Array} key A 32- or 64-byte key: data key followed by a distinct tweak key.
 * @param {import('./aes-xts').AESXTSOptions} options Backend, fixed capacity and AES modules.
 * @returns {import('./aes-xts').AESXTS} Synchronous storage cipher; provides no authentication.
 */
exports.createAESXTS = function (key, options) {
  options = options || {};
  if (!isUint8Array(key) || (key.length !== 32 && key.length !== 64)) throw new Error('XTS key length');
  var half = key.length / 2, different = 0, i;
  for (i = 0; i < half; i++) different |= key[i] ^ key[half + i];
  if (!different) throw new Error('XTS key halves must differ');
  var capacity = options.capacity === undefined ? 65536 : options.capacity;
  if (capacity !== Math.floor(capacity) || capacity < 16 || capacity > 16777216) throw new Error('capacity');
  return openContext(initializeXTS, key, options, capacity, true);
};

function initializeXTS(key, options, capacity, xts, core) {
  if (core.xtsKernel) return initializeXTSKernel(key, capacity, core);
  var half = key.length / 2, b = core.bytes, w = core.words;
  var buffer = b.buffer;
  var backend = core.backend, inverseSimd = core.inverseSimd, forwardSimd = core.forwardSimd, dead = false;
  var useSimd = core.simd;
  var DATA = 11824, IV = 9184, T = 9200, INITIAL = 9232, S = 9248, nr = half / 4 + 6;
  var io = require('./buffer.js')(b, w, capacity, DATA, 53248);
  var tweakKey = new Uint8Array(buffer, 9280, 240), dataKey = new Uint8Array(buffer, 9520, 240);
  var expanded = new Uint8Array(buffer, 8704, 240);
  w[S / 4] = 1; if (b[S] !== 1) throw new Error('little-endian host required'); w[S / 4] = 0;
  b.set(key.subarray(half), 8704); core.k(half / 4); tweakKey.set(expanded);
  b.set(key.subarray(0, half), 8704); core.k(half / 4); dataKey.set(expanded);
  if (core.inverseKey) core.inverseKey(nr);
  if (core.simdKey) core.simdKey(nr);
  var tweakKeyIsActive = false;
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
    b.set(tweak, T);
    if (!tweakKeyIsActive) {
      expanded.set(tweakKey);
      tweakKeyIsActive = true;
    }
    core.r(T, 16, nr, 0, 128);
    // Decryption uses the separate inverse schedule or the prepared bitplanes.
    if (!decrypt) {
      expanded.set(dataKey);
      tweakKeyIsActive = false;
    }
    input = io.source(input, output, n);
    for (pos = 0; pos < body; pos += take) {
      take = Math.min(io.size, body - pos); io.load(input, pos, take);
      var accelerated = (decrypt ? inverseSimd : forwardSimd) && take >= 256 ? take & ~127 : 0;
      if (accelerated) {
        if (decrypt) {
          move(INITIAL, T, 16);
          core.x(DATA, accelerated);
          move(T, INITIAL, 16);
          inverseSimd.r(DATA, accelerated, nr, 2);
        } else {
          forwardSimd.r(DATA, accelerated, nr);
        }
      }
      if (accelerated < take) {
        var remaining = take - accelerated, at = DATA + accelerated;
        move(INITIAL, T, 16);
        core.x(at, remaining);
        if (decrypt) {
          clear(IV, 16);
          core.d(at, remaining, nr, 1);
        } else {
          core.r(at, remaining, nr, 0, 128);
        }
        move(T, INITIAL, 16);
        core.x(at, remaining);
      }
      io.copy(output, take, pos);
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

function initializeXTSKernel(key, capacity, core) {
  var b = core.bytes, rounds = key.length / 8 + 6, dead = false;
  var io = require('./buffer.js')(b, core.words, capacity, 11824, 53248);
  core.xtsSetup(key);

  function run(tweak, input, output) {
    var n = input.length, pos, take;
    if (dead) throw new Error('destroyed');
    if (n < 16 || n > capacity || output.length < n) throw new Error('XTS length');
    if (tweak.length !== 16) throw new Error('XTS tweak length');
    b.set(tweak, 9200);
    if (n > io.size) input = io.source(input, output, n);
    for (pos = 0; pos < n; pos += take) {
      take = Math.min(n - pos, io.size);
      // Keep the final complete block with its ciphertext-stealing partner.
      if (n - pos > take && n - pos - take < 16) take -= 16;
      io.load(input, pos, take);
      core.xtsKernel(take, rounds, pos === 0 ? 1 : 0);
      io.copy(output, take, pos);
    }
    return n;
  }

  function destroy() {
    if (dead) return;
    if (typeof b.fill === 'function') b.fill(0);
    else for (var i = 0; i < b.length; i++) b[i] = 0;
    dead = true;
  }

  var context = { backend: 'wasm', simd: core.simd, capacity: capacity, destroy: destroy };
  context[core.xtsEncrypt ? 'encrypt' : 'decrypt'] = run;
  return context;
}
