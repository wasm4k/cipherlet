'use strict';

var wasm = require('./wasm-instances.js');
var seedSbox = require('./aes-sbox.js');

var IV = 9184, EK = 8704, TE = 512;

function xt(x) { return (x << 1) ^ ((x >>> 7) * 283); }
function rot(x, n) { return (x << n) | (x >>> (32 - n)); }
function sub(bytes, x) {
  return bytes[x & 255] | (bytes[(x >>> 8) & 255] << 8) |
    (bytes[(x >>> 16) & 255] << 16) | (bytes[x >>> 24] << 24);
}

// The exact CTR SIMD module keeps its hot loop and key planes in Wasm. Its
// scalar schedule and forward T-tables are initialized here so setup still
// uses one Wasm module and the shared fixed memory layout.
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
  var low = bytes[IV + 12] * 16777216 + (bytes[IV + 13] << 16) +
    (bytes[IV + 14] << 8) + bytes[IV + 15];
  var limit = bits < 32 ? Math.pow(2, bits) : 4294967296;
  var start = bits < 32 ? low % limit : low;
  var blocks = Math.ceil(n / 16), first, offset, current, room, takeBlocks, take;
  // The common path enters the vector loop directly. The wrapper handles
  // scalar edges and splits only when the requested counter field wraps.
  if (blocks <= limit - start) {
    first = ((8 - (low & 7)) & 7) * 16;
    if (kernel.b && first === 0 && n >= 128 && n % 128 === 0) kernel.b(p, n, rounds, low);
    else kernel.r(p, n, rounds);
    return;
  }
  offset = 0;
  while (offset < n) {
    current = bytes[IV + 12] * 16777216 + (bytes[IV + 13] << 16) +
      (bytes[IV + 14] << 8) + bytes[IV + 15];
    room = limit - (bits < 32 ? current % limit : current);
    takeBlocks = Math.min(Math.ceil((n - offset) / 16), room);
    take = Math.min(n - offset, takeBlocks * 16);
    kernel.r(p + offset, take, rounds);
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
    var kernel = kernels.get('kernel');
    var bytes = new Uint8Array(kernels.buffer), words = new Uint32Array(kernels.buffer);

    if (owner) owner.clear(bytes);
    seedSbox(bytes);

    var simdCtr = kind === 'ctr' && !kernel.t && kernel.v;
    if (simdCtr) seedForwardTables(bytes, words);
    if (kind === 'inverse') {
      kernel.t();
      kernel.l();
    } else if (!simdCtr) {
      kernel.t();
    }

    var run = kernel.r;
    if (kind === 'ctr') {
      run = function (p, n, rounds, mode, bits) {
        if (simdCtr) simdCounterRun(kernel, bytes, p, n, rounds, bits);
        else kernel.r(p, n, rounds, bits);
      };
    }
    var key = kernel.k;
    var simdKey = kernel.v;
    if (simdCtr) {
      key = function (nk) {
        expandForwardKey(bytes, words, nk);
        kernel.v(nk + 6);
      };
      simdKey = null;
    }

    return {
      bytes: bytes,
      words: words,
      backend: 'wasm',
      simd: !!simdCtr,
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

/** @internal Open one exact AES Wasm module without optional fallback kernels. */
exports.backendFor = backendFor;
