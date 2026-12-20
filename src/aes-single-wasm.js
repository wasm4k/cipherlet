'use strict';

var wasm = require('./wasm-instances.js');
var seedSbox = require('./aes-sbox.js');

var IV = 9184, EK = 8704, TE = 512;
var BK = 9792;
var XTS_TWEAK_KEY = 9280;

function xt(x) { return (x << 1) ^ ((x >>> 7) * 283); }
function rot(x, n) { return (x << n) | (x >>> (32 - n)); }
function sub(bytes, x) {
  return bytes[x & 255] | (bytes[(x >>> 8) & 255] << 8) |
    (bytes[(x >>> 16) & 255] << 16) | (bytes[x >>> 24] << 24);
}

// The standalone CTR SIMD module keeps its hot loop and key planes in Wasm.
// Its scalar schedule and forward T-tables are initialized here so setup uses
// the same fixed memory layout as the scalar fallback.
function seedForwardTables(bytes, words) {
  var i, s, d, v;
  for (i = 0; i < 256; i++) {
    s = bytes[i]; d = xt(s);
    v = d | (s << 8) | (s << 16) | ((d ^ s) << 24);
    words[TE / 4 + i] = v;
    words[TE / 4 + 256 + i] = rot(v, 8);
    words[TE / 4 + 512 + i] = rot(v, 16);
    words[TE / 4 + 768 + i] = rot(v, 24);
  }
}

function expandForwardKey(bytes, words, nk) {
  var i, t, rc = 1;
  for (i = nk; i < 4 * (nk + 7); i++) {
    t = words[EK / 4 + i - 1];
    if (i % nk === 0) { t = sub(bytes, rot(t, 24)) ^ rc; rc = xt(rc); }
    else if (nk === 8 && i % nk === 4) t = sub(bytes, t);
    words[EK / 4 + i] = words[EK / 4 + i - nk] ^ t;
  }
}

// CBC and XTS use the forward planes for batches and the inverse schedule
// for scalar blocks. Prepare both representations once per key.
function seedInverse(bytes, words, nr) {
  var i, x, p, q, d, v, r, j;
  var td = 4608 / 4, dk = 8944 / 4;
  for (i = 0; i < 256; i++) {
    bytes[256 + bytes[i]] = i;
    p = xt(i); q = xt(p); d = xt(q);
    v = (d ^ q ^ p) | ((d ^ i) << 8) | ((d ^ q ^ i) << 16) | ((d ^ p ^ i) << 24);
    x = td + bytes[i];
    words[x] = v; words[x + 256] = rot(v, 8);
    words[x + 512] = rot(v, 16); words[x + 768] = rot(v, 24);
  }
  for (r = 0; r <= nr; r++) {
    for (j = 0; j < 4; j++) {
      x = words[EK / 4 + 4 * (nr - r) + j];
      if (r && r !== nr) x = words[td + bytes[x & 255]] ^ words[td + 256 + bytes[(x >>> 8) & 255]] ^
        words[td + 512 + bytes[(x >>> 16) & 255]] ^ words[td + 768 + bytes[x >>> 24]];
      words[dk + 4 * r + j] = x;
    }
  }
}

function seedVectorKey(words, rounds) {
  var round, bit, word, keyWord, planeWord, mask;
  for (round = 0; round <= rounds; round++) {
    keyWord = EK / 4 + round * 4;
    planeWord = BK / 4 + round * 32;
    for (bit = 0; bit < 8; bit++) {
      mask = (0x01010101 << bit) >>> 0;
      for (word = 0; word < 4; word++)
        words[planeWord + bit * 4 + word] = ((words[keyWord + word] & mask) >>> bit) * 255;
    }
  }
}

function addCounter(bytes, blocks, bits) {
  var at = IV + 15, remaining = bits, carry = blocks, width, modulus, mask, sum;
  while (carry && remaining > 0) {
    width = Math.min(8, remaining); modulus = Math.pow(2, width); mask = modulus - 1;
    sum = (bytes[at] & mask) + carry % modulus;
    bytes[at] = (bytes[at] & ~mask) | (sum & mask);
    carry = Math.floor(carry / modulus) + Math.floor(sum / modulus);
    remaining -= width; at--;
  }
}

function simdCounterRun(kernel, bytes, p, n, rounds, bits) {
  var blocks = Math.ceil(n / 16), low, limit, start, first, offset, current, room, takeBlocks, take;
  // Short requests almost always stay below the 32-bit counter-word carry.
  // Keep that common path to a few byte checks and one kernel call.
  if (n < 256 && bits >= 32 &&
      (bytes[IV + 12] !== 255 || bytes[IV + 13] !== 255 || bytes[IV + 14] !== 255 ||
       bytes[IV + 15] + blocks <= 256)) {
    if (n <= 64) kernel.r(p, n, rounds, 1);
    else kernel.r(p, n, rounds);
    return;
  }
  low = bytes[IV + 12] * 16777216 + (bytes[IV + 13] << 16) +
    (bytes[IV + 14] << 8) + bytes[IV + 15];
  limit = bits < 32 ? Math.pow(2, bits) : 4294967296;
  start = bits < 32 ? low % limit : low;
  // The common path enters the vector loop directly. The wrapper handles
  // scalar edges and splits only when the requested counter field wraps.
  if (blocks <= limit - start) {
    first = ((8 - (low & 7)) & 7) * 16;
    if (kernel.b && first === 0 && n >= 128 && n % 128 === 0) kernel.b(p, n, rounds, low);
    else kernel.r(p, n, rounds, 1);
    return;
  }
  offset = 0;
  while (offset < n) {
    current = bytes[IV + 12] * 16777216 + (bytes[IV + 13] << 16) +
      (bytes[IV + 14] << 8) + bytes[IV + 15];
    room = limit - (bits < 32 ? current % limit : current);
    takeBlocks = Math.min(Math.ceil((n - offset) / 16), room);
    take = Math.min(n - offset, takeBlocks * 16);
    kernel.r(p + offset, take, rounds, 0);
    offset += take;
    if (offset < n) addCounter(bytes, takeBlocks, bits);
  }
}

function backendFor(mode, encrypt) {
  var kind = mode === 'ctr' ? 'ctr' : mode === 'gcm' ? 'gcm' :
    ((mode === 'cbc' && !encrypt) || ((mode === 'kw' || mode === 'kwp') && !encrypt) ? 'inverse' : 'aes');

  function backend(options, xts, owner) {
    var pages = mode === 'gcm' ? 2 : 1;
    var kernels = wasm.kernels(options, pages, owner);
    var kernel = kernels.get('kernelSimd', true) || kernels.get('kernel');
    var bytes = new Uint8Array(kernels.buffer), words = new Uint32Array(kernels.buffer);

    if (owner) owner.clear(bytes);
    seedSbox(bytes);

    if (mode === 'ccm') {
      if (!kernel.m || !kernel.p) throw new Error('single AES kernel is unavailable for this operation');
      seedForwardTables(bytes, words);
      return {
        bytes: bytes, words: words, backend: 'wasm', simd: !!kernel.b,
        extraModes: true, r: kernel.m, ccmPayload: kernel.p,
        k: function (nk) {
          expandForwardKey(bytes, words, nk);
          if (kernel.b) seedVectorKey(words, nk + 6);
        }
      };
    }

    if (mode === 'cbc' && kernel.c) {
      if (encrypt) throw new Error('AES-CBC SIMD encryption kernel unavailable');
      return {
        bytes: bytes,
        words: words,
        backend: 'wasm',
        simd: true,
        k: function (nk) {
          expandForwardKey(bytes, words, nk);
          seedVectorKey(words, nk + 6);
          seedInverse(bytes, words, nk + 6);
        },
        d: kernel.c
      };
    }

    var simdCtr = kind === 'ctr' && !kernel.t && (kernel.v || kernel.b);
    var simdGcm = kind === 'gcm' && !kernel.t && kernel.b;
    var directCtr = mode === 'ctr' ? kernel.r : null;
    if ((kind === 'ctr' && !kernel.t) || simdGcm) seedForwardTables(bytes, words);
    if (kind === 'inverse') {
      kernel.t();
      kernel.l();
    } else if (kernel.t) {
      kernel.t();
    }

    var run = kernel.r;
    if (mode === 'ctr') {
      if (simdCtr) {
        run = function (p, n, rounds, unused, bits) {
          simdCounterRun(kernel, bytes, p, n, rounds, bits);
        };
      } else {
        run = function (p, n, rounds, unused, bits) { kernel.r(p, n, rounds, bits); };
      }
    }
    var key = kernel.k;
    var simdKey = kernel.v;
    if (simdCtr || simdGcm) {
      key = function (nk) {
        expandForwardKey(bytes, words, nk);
        if (kernel.v) kernel.v(nk + 6);
        else seedVectorKey(words, nk + 6);
      };
      simdKey = null;
    } else if (kind === 'ctr' && !key) {
      key = function (nk) { expandForwardKey(bytes, words, nk); };
    }

    return {
      bytes: bytes,
      words: words,
      backend: 'wasm',
      simd: !!(simdCtr || simdGcm),
      ctr: directCtr,
      inverseTables: kind === 'inverse',
      extraModes: mode === 'kw' || mode === 'kwp' || mode === 'cbc' && !encrypt,
      k: key,
      r: run,
      h: kernel.h,
      u: kernel.u,
      g: kernel.g,
      gcmD: kernel.d,
      a: kernel.a,
      w: kernel.w,
      d: kernel.d,
      v: kernel.v,
      simdKey: simdKey,
      inverseKey: kernel.i
    };
  }

  backend.withInstances = wasm.withInstances;
  backend.instanceName = 'kernel';
  return backend;
}

/** @internal Open a directional AES-XTS scalar kernel with optional SIMD. */
function xtsBackendFor(encrypt) {
  function backend(options, xts, owner) {
    var kernels = wasm.kernels(options, 1, owner);
    var kernel = kernels.get('kernelSimd', true) || kernels.get('kernel');
    var bytes = new Uint8Array(kernels.buffer), words = new Uint32Array(kernels.buffer);
    var scalar = encrypt ? kernel.s : kernel.z;
    var accelerated = encrypt ? kernel.x && !kernel.t : kernel.y && !kernel.t;
    var run = scalar;
    if (!run && accelerated) run = encrypt ? kernel.x : kernel.y;
    var simd = !!accelerated;
    if (!run) throw new Error('invalid AES-XTS ' + (encrypt ? 'encryption' : 'decryption') + ' kernel');
    if (owner) owner.clear(bytes);
    seedSbox(bytes);
    seedForwardTables(bytes, words);

    function setup(key) {
      var half = key.length / 2, nk = half / 4, nr = nk + 6, i, tmp;
      bytes.set(key.subarray(half), EK);
      expandForwardKey(bytes, words, nk);
      bytes.set(bytes.subarray(EK, EK + 16 * (nr + 1)), XTS_TWEAK_KEY);
      bytes.set(key.subarray(0, half), EK);
      expandForwardKey(bytes, words, nk);
      if (simd) seedVectorKey(words, nr);
      if (!encrypt) {
        seedInverse(bytes, words, nr);
        if (kernel.z) return;
        // The shared block routine reverses the column order for inverse AES.
        for (i = 8944 / 4; i < 8944 / 4 + 4 * (nr + 1); i += 4) {
          tmp = words[i + 1]; words[i + 1] = words[i + 3]; words[i + 3] = tmp;
        }
      }
    }
    return {
      bytes: bytes, words: words, backend: 'wasm', simd: simd,
      xtsKernel: run, xtsSetup: setup, xtsEncrypt: encrypt
    };
  }

  backend.withInstances = wasm.withInstances;
  backend.instanceName = 'kernel';
  return backend;
}

/** @internal Open one AES mode kernel with an optional SIMD replacement. */
exports.backendFor = backendFor;
exports.xtsBackendFor = xtsBackendFor;
