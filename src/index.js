'use strict';

var wasmCode = require('./wasm.js');

var jsCore = require('./js.js');
var createChaCha20 = require('./chacha.js');
var IV = 9184, HS = 9200, H = 9216, MASK = 9232, SCRATCH = 9248, COUNTER = 9280, CHAIN = 9296, LAST = 9312;

/**
 * Create a reusable AES key context. All setup is synchronous and explicit.
 * Allocates one 64 KiB page with gcm:false, otherwise two. Operations use an in-place chunk window.
 * Data buffers are allocated only here; successful operations write to caller-owned outputs.
 * @param {Uint8Array} key A 16-, 24-, or 32-byte AES key; copied during setup.
 * @param {import('./index').AESOptions} [options] Backend, binary modules and fixed capacity.
 * @returns {import('./index').AES} Prepared AES context; call destroy() after use.
 */
function createAES(key, options) {
  options = options || {};
  if (!(key instanceof Uint8Array) || (key.length !== 16 && key.length !== 24 && key.length !== 32)) throw new Error('AES key length');
  var capacity = options.capacity === undefined ? 65536 : options.capacity;
  if (capacity !== Math.floor(capacity) || capacity < 16 || capacity > 0x7ffe0000 - 74816) throw new Error('capacity');
  var backend = options.backend || 'auto', modules = options.modules;
  if (backend !== 'auto' && backend !== 'wasm' && backend !== 'js') throw new Error('backend');
  var useWasm = backend !== 'js' && modules && typeof WebAssembly === 'object';
  function supported(bytes) {
    if (!useWasm || !bytes) return false;
    if (!wasmCode.valid(bytes) || bytes.byteLength > 4096) throw new Error('Wasm module size');
    return wasmCode.supported(bytes);
  }
  var useCounterSimd = supported(modules && modules.ctrSimd);
  var useInverseSimd = supported(modules && modules.inverseSimd);
  var useSimd = useCounterSimd || useInverseSimd;
  var gcm = options.gcm !== false, DATA = 11712;
  var memory, buffer, core, enc, dec, gh, ctr, simd, inverseSimd, counterRun, pages = gcm ? 2 : 1;
  var nr = key.length / 4 + 6, dead = false;
  function instance(bytes) {
    if (!wasmCode.valid(bytes) || bytes.byteLength > 4096) throw new Error('Wasm module size');
    return new WebAssembly.Instance(wasmCode.module(bytes), { e: { m: memory } }).exports;
  }
  if (useWasm) {
    // Exact initial/maximum limits: the backing store can never grow.
    memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
    enc = instance(modules.aes); dec = instance(modules.inverse); if (gcm) gh = instance(modules.ghash);
    ctr = instance(modules.ctr);
    counterRun = ctr.r;
    if (useCounterSimd) { simd = instance(modules.ctrSimd); counterRun = runCounter; }
    if (useInverseSimd) inverseSimd = instance(modules.inverseSimd);
    core = { a: enc.a, t: enc.t, k: enc.k, w: enc.w, v: dec.w, r: run, d: inverseSimd ? runInverse : dec.r, h: gh && gh.k, u: gcm && (simd ? simd.u : gh.u) };
    backend = 'wasm'; buffer = memory.buffer;
  } else {
    if (backend === 'wasm') throw new Error('Wasm modules required');
    backend = 'js';
    buffer = new ArrayBuffer(pages * 65536); core = jsCore(buffer);
  }
  var b = new Uint8Array(buffer), words = new Uint32Array(buffer);
  var io = require('./buffer.js')(buffer, capacity, DATA, 53248), windowSize = io.size, copyOut = io.copy;
  function run(p, n, rounds, mode, bits) {
    if (mode === 1) counterRun(p, n, rounds, bits);
    else if (mode === 3) enc.m(p, n, rounds);
    else enc.r(p, n, rounds, mode);
  }
  function runInverse(p, n, rounds) {
    if (n < 256) { dec.r(p, n, rounds); return; }
    var body = n & ~127;
    inverseSimd.r(p, body, rounds);
    // The accelerator preserves the last ciphertext block in IV for chaining.
    if (body < n) dec.r(p + body, n - body, rounds);
  }
  function counterLow(low) {
    words[IV / 4 + 3] = (low >>> 24) | ((low >>> 8) & 65280) | ((low << 8) & 16711680) | (low << 24);
  }
  function runCounter(p, n, rounds, bits) {
    // Small inputs and batches crossing a counter-field boundary use scalar AES.
    // The SIMD loop handles only complete batches of eight aligned counters.
    if (n < 256) { ctr.r(p, n, rounds, bits); return; }
    var low = b[IV + 12] * 16777216 + (b[IV + 13] << 16) + (b[IV + 14] << 8) + b[IV + 15];
    var limit = bits < 32 ? Math.pow(2, bits) : 4294967296;
    if (low % limit + Math.ceil(n / 16) > limit) { ctr.r(p, n, rounds, bits); return; }
    var first = ((8 - (low & 7)) & 7) * 16, body = (n - first) & ~127;
    if (first) ctr.r(p, first, rounds, bits);
    low += first / 16; counterLow(low);
    simd.r(p + first, body, rounds);
    low += body / 16; counterLow(low);
    if (first + body < n) ctr.r(p + first + body, n - first - body, rounds, bits);
  }
  // Wasm and this fixed-buffer JS backend use little-endian words.
  words[SCRATCH / 4] = 1;
  if (b[SCRATCH] !== 1) throw new Error('little-endian host required');
  words[SCRATCH / 4] = 0;
  core.t();
  if (dec) dec.t();
  b.set(key, 8704); core.k(key.length / 4);
  if (simd) simd.k(nr);
  else if (inverseSimd) inverseSimd.k(nr);
  if (dec) dec.k(nr);
  if (gcm) { core.r(H, 16, nr, 0, 128); core.h(); }

  function ready(n, out, needed) {
    if (dead) throw new Error('destroyed');
    if (n > capacity || out.length < needed) throw new Error('capacity');
  }
  function iv16(iv) {
    if (iv.length !== 16) throw new Error('IV length');
    b.set(iv, IV);
  }
  function move(to, from) {
    words[to / 4] = words[from / 4]; words[to / 4 + 1] = words[from / 4 + 1];
    words[to / 4 + 2] = words[from / 4 + 2]; words[to / 4 + 3] = words[from / 4 + 3];
  }
  function counterAt(blocks, bits) {
    move(IV, COUNTER);
    var at = IV + 15, width, mask, sum;
    while (blocks && bits > 0) {
      width = Math.min(8, bits); mask = (1 << width) - 1;
      sum = (b[at] & mask) + blocks % (mask + 1);
      b[at] = (b[at] & ~mask) | (sum & mask);
      blocks = Math.floor(blocks / (mask + 1)) + (sum >>> width);
      bits -= width; at--;
    }
  }
  function crypt(input, output, n, bits, hash) {
    var pos, take;
    if (n <= windowSize) {
      io.load(input, 0, n); core.r(DATA, n, nr, 1, bits);
      if (hash) core.u(DATA, n);
      return copyOut(output, n);
    }
    move(COUNTER, IV);
    input = io.source(input, output, n);
    for (pos = 0; pos < n; pos += take) {
      take = Math.min(windowSize, n - pos); io.load(input, pos, take);
      counterAt(pos / 16, bits); core.r(DATA, take, nr, 1, bits);
      if (hash) core.u(DATA, take);
      copyOut(output, take, pos);
    }
    return n;
  }
  function clear(p, n) { for (var i = p; i < p + n; i++) b[i] = 0; }
  function resetHash() { words[HS / 4] = words[HS / 4 + 1] = words[HS / 4 + 2] = words[HS / 4 + 3] = 0; }
  function length64(at, bytes) {
    var hi = Math.floor(bytes / 536870912), lo = (bytes * 8) >>> 0;
    b[at] = hi >>> 24; b[at + 1] = hi >>> 16; b[at + 2] = hi >>> 8; b[at + 3] = hi;
    b[at + 4] = lo >>> 24; b[at + 5] = lo >>> 16; b[at + 6] = lo >>> 8; b[at + 7] = lo;
  }
  function hashInput(input, length) {
    var pos, n = length === undefined ? input.length : length, take;
    for (pos = 0; pos < n; pos += take) {
      take = Math.min(windowSize, n - pos); io.load(input, pos, take); core.u(DATA, take);
    }
  }
  function gcmStart(iv, aad) {
    if (!gcm) throw new Error('GCM disabled');
    if (!iv.length) throw new Error('IV length');
    clear(IV, 16); resetHash();
    if (iv.length === 12) { b.set(iv, IV); b[IV + 15] = 1; }
    else {
      hashInput(iv); clear(SCRATCH, 16); length64(SCRATCH + 8, iv.length); core.u(SCRATCH, 16);
      for (var i = 0; i < 16; i++) b[IV + i] = b[HS + i];
      resetHash();
    }
    for (var j = 0; j < 16; j++) b[MASK + j] = b[IV + j];
    core.r(MASK, 16, nr, 0, 128);
    for (j = IV + 15; j >= IV + 12; j--) { b[j] = (b[j] + 1) & 255; if (b[j]) break; }
    if (aad) hashInput(aad);
  }
  function gcmFinish(aad, n) {
    length64(SCRATCH, aad ? aad.length : 0); length64(SCRATCH + 8, n); core.u(SCRATCH, 16);
  }
  function tagBytes(bits) {
    if (bits === undefined) return 16;
    if (bits !== 32 && bits !== 64 && bits !== 96 && bits !== 104 && bits !== 112 && bits !== 120 && bits !== 128) throw new Error('tag length');
    return bits / 8;
  }

  var context = {
    /** Selected execution backend: 'wasm' or 'js'. @type {string} */
    backend: backend,
    /** Whether either optional SIMD accelerator was selected during setup. @type {boolean} */
    simd: useSimd,
    /** Maximum plaintext/CTR bytes per operation. @type {number} */
    capacity: capacity,
    /** Whether GCM and its second memory page are enabled. @type {boolean} */
    gcm: gcm,
    /** Maximum key bytes accepted by KW/KWP, bounded by the private window. @type {number} */
    wrapCapacity: Math.min(capacity, windowSize - 8),
    /**
     * Encrypt or decrypt AES-CTR. The rightmost counterBits bits wrap as in WebCrypto.
     * @param {Uint8Array} counter A 16-byte counter, left unchanged.
     * @param {Uint8Array} input Raw input bytes; arbitrary external overlap with output is supported.
     * @param {Uint8Array} output Destination of at least input.length bytes.
     * @param {number} [counterBits=128] Counter width, 1 through 128.
     * @returns {number} Bytes written. Rejects any operation that would repeat a counter.
     */
    ctr: function (counter, input, output, counterBits) {
      var bits = counterBits === undefined ? 128 : counterBits, n = input.length;
      ready(n, output, n);
      if (bits !== (bits | 0) || bits < 1 || bits > 128 || (bits < 32 && Math.ceil(n / 16) > Math.pow(2, bits))) throw new Error('counter length');
      iv16(counter); return crypt(input, output, n, bits, false);
    },
    /**
     * Encrypt AES-CBC with WebCrypto-compatible PKCS#7 padding.
     * @param {Uint8Array} iv A 16-byte unpredictable IV.
     * @param {Uint8Array} input Plaintext bytes.
     * @param {Uint8Array} output Destination of at least (floor(input.length/16)+1)*16 bytes.
     * @returns {number} Padded ciphertext length.
     */
    cbcEncrypt: function (iv, input, output) {
      var n = input.length, pad = 16 - n % 16, total = n + pad, pos, take, bytes, i;
      ready(n, output, total); iv16(iv); input = io.source(input, output, n);
      for (pos = 0; pos < total; pos += take) {
        take = Math.min(windowSize, total - pos); bytes = Math.min(take, n - pos);
        if (bytes > 0) io.load(input, pos, bytes);
        for (i = Math.max(0, bytes); i < take; i++) b[DATA + i] = pad;
        core.r(DATA, take, nr, 2, 128); move(IV, DATA + take - 16); copyOut(output, take, pos);
      }
      return total;
    },
    /**
     * Decrypt AES-CBC and validate/remove PKCS#7 padding before writing output.
     * @param {Uint8Array} iv The 16-byte IV.
     * @param {Uint8Array} input Nonempty ciphertext with length divisible by 16.
     * @param {Uint8Array} output Destination of at least input.length bytes.
     * @returns {number} Plaintext length, or -1 on invalid padding; output is untouched on failure.
     */
    cbcDecrypt: function (iv, input, output) {
      var n = input.length, pad, bad, i, pos, take, body = n - 16;
      ready(n - 16, output, n);
      if (!n || n % 16 || n > capacity + 16) throw new Error('CBC length');
      iv16(iv);
      if (n <= windowSize) {
        b.set(input, DATA); core.d(DATA, n, nr);
        pad = b[DATA + n - 1]; bad = (pad < 1 || pad > 16) ? 1 : 0;
        for (i = 1; i <= 16; i++) bad |= (b[DATA + n - i] ^ pad) & -(i <= pad);
        if (bad) { clear(DATA, n); return -1; }
        if (n - pad > capacity) { clear(DATA, n); throw new Error('capacity'); }
        return copyOut(output, n - pad);
      }
      move(COUNTER, IV);
      if (body) for (i = 0; i < 16; i++) b[IV + i] = input[body - 16 + i];
      for (i = 0; i < 16; i++) b[LAST + i] = input[body + i];
      core.d(LAST, 16, nr); pad = b[LAST + 15]; bad = (pad < 1 || pad > 16) ? 1 : 0;
      for (i = 1; i <= 16; i++) bad |= (b[LAST + 16 - i] ^ pad) & -(i <= pad);
      if (bad) { clear(LAST, 16); return -1; }
      if (n - pad > capacity) { clear(LAST, 16); throw new Error('capacity'); }
      move(IV, COUNTER); input = io.source(input, output, body);
      for (pos = 0; pos < body; pos += take) {
        take = Math.min(windowSize, body - pos); io.load(input, pos, take); move(CHAIN, DATA + take - 16);
        core.d(DATA, take, nr); move(IV, CHAIN); copyOut(output, take, pos);
      }
      for (i = 0; i < 16 - pad; i++) output[body + i] = b[LAST + i];
      clear(LAST, 16); return n - pad;
    },
    /**
     * Encrypt AES-GCM and append its authentication tag, as in SubtleCrypto. Throws if GCM is disabled.
     * @param {Uint8Array} iv Unique nonce for this key; 12 bytes recommended.
     * @param {Uint8Array} input Plaintext bytes.
     * @param {Uint8Array} output Destination for ciphertext followed by tag.
     * @param {Uint8Array} [aad] Additional authenticated bytes.
     * @param {number} [tagLength=128] Tag size in bits: 32, 64, 96, 104, 112, 120, or 128.
     * @returns {number} Ciphertext plus tag length.
     */
    gcmEncrypt: function (iv, input, output, aad, tagLength) {
      var t = tagBytes(tagLength), n = input.length, i;
      ready(n, output, n + t); gcmStart(iv, aad);
      crypt(input, output, n, 32, true); gcmFinish(aad, n);
      for (i = 0; i < t; i++) output[n + i] = b[HS + i] ^ b[MASK + i];
      return n + t;
    },
    /**
     * Authenticate AES-GCM before exposing plaintext. Throws if GCM is disabled.
     * @param {Uint8Array} iv Nonce used for encryption.
     * @param {Uint8Array} input Ciphertext followed by its tag.
     * @param {Uint8Array} output Destination of at least input.length minus tag bytes.
     * @param {Uint8Array} [aad] Additional authenticated bytes.
     * @param {number} [tagLength=128] Tag length in bits, matching encryption.
     * @returns {number} Plaintext length, or -1 on authentication failure; output is untouched on failure.
     */
    gcmDecrypt: function (iv, input, output, aad, tagLength) {
      var t = tagBytes(tagLength), n = input.length - t, bad = 0, i;
      ready(Math.max(n, 0), output, Math.max(n, 0));
      if (!gcm) throw new Error('GCM disabled');
      if (n < 0) return -1;
      gcmStart(iv, aad); hashInput(input, n); gcmFinish(aad, n);
      for (i = 0; i < t; i++) bad |= input[n + i] ^ b[HS + i] ^ b[MASK + i];
      if (bad) return -1;
      if (n <= windowSize) { core.r(DATA, n, nr, 1, 32); return copyOut(output, n); }
      return crypt(input, output, n, 32, false);
    },
    /** Erase the context's complete fixed buffer and permanently disable its operations. @returns {void} */
    destroy: function () {
      if (typeof b.fill === 'function') {
        b.fill(0);
      } else {
        for (var i = 0; i < words.length; i++) words[i] = 0;
      }
      dead = true;
    }
  };
  require('./aes-modes.js')(context, b, words, core, DATA, nr, ready, copyOut, clear, io, crypt, counterAt);
  return context;
}

exports.createAES = createAES;
exports.createChaCha20 = createChaCha20;

/**
 * Prepare XChaCha20 and XChaCha20-Poly1305 with 24-byte nonces.
 * Reuses the ChaCha modules and one fixed 64 KiB page at any capacity; all calls are synchronous.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./index').ChaCha20Options} [options] Backend, modules and capacity.
 * @returns {import('./index').XChaCha20} Reusable context; destroy after use.
 */
exports.createXChaCha20 = function (key, options) {
  return createChaCha20(key, options, true);
};

/**
 * Prepare Salsa20/20 with a 32-byte key and 8-byte nonces in one fixed 64 KiB page.
 * @param {Uint8Array} key Key copied during synchronous setup.
 * @param {import('./index').Salsa20Options} [options] Fixed capacity and backend modules.
 * @returns {import('./index').Salsa20} Reusable raw stream context.
 */
exports.createSalsa20 = function (key, options) { return require('./salsa.js')(key, options, false); };

/**
 * Prepare XSalsa20 and NaCl/libsodium-compatible secretbox in one fixed 64 KiB page.
 * @param {Uint8Array} key A 32-byte key, copied during synchronous setup.
 * @param {import('./index').Salsa20Options} [options] Fixed capacity and backend modules.
 * @returns {import('./index').XSalsa20} Reusable stream and authenticated-encryption context.
 */
exports.createXSalsa20 = function (key, options) { return require('./salsa.js')(key, options, true); };

/**
 * Prepare AES-XTS storage encryption with a distinct pair of AES keys.
 * @param {Uint8Array} key Concatenated data and tweak keys, 32 or 64 bytes total.
 * @param {import('./index').AESXTSOptions} [options] Fixed capacity and scalar AES modules.
 * @returns {import('./index').AESXTS} Synchronous storage cipher with ciphertext stealing.
 */
exports.createAESXTS = require('./xts.js');

/**
 * Compile Wasm binaries synchronously for reuse across independent key contexts.
 * @type {typeof import('./index').prepareModules}
 */
exports.prepareModules = wasmCode.prepare;
