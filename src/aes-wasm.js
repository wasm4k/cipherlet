'use strict';

var wasm = require('./wasm-instances.js');
var seedSbox = require('./aes-sbox.js');

/**
 * Wasm backend for AES and AES-XTS. Requires the selected scalar modules;
 * optional SIMD modules fall back to scalar during synchronous setup.
 * @type {import('./aes').AESBackend}
 */
function aesWasm(options, xts, owner) {
  var gcm = !xts && options.gcm !== false, pages = gcm ? 2 : 1;
  var kernels = wasm.kernels(options, pages, owner);
  var b = new Uint8Array(kernels.buffer), words = new Uint32Array(kernels.buffer), IV = 9184;
  var enc = kernels.get('aes', 'tkrwmxa'), dec = kernels.get('inverse', 'tkrw');
  var gh = gcm ? kernels.get('ghash', 'ku') : null;
  var ctr = xts ? null : kernels.get('ctr', 'r');
  var simd = xts ? null : kernels.get('ctrSimd', 'kru', true);
  var inverseSimd = kernels.get('inverseSimd', 'kr', true);
  var forwardSimd = xts ? kernels.get('forwardSimd', 'kr', true) : null;
  var counterRun = simd ? runCounter : ctr && ctr.r;
  if (owner) {
    owner.clear(b);
    seedSbox(b);
  }
  enc.t(); dec.t();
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
  return {
    bytes: b, words: words, backend: 'wasm', simd: !!(simd || inverseSimd || forwardSimd),
    a: enc.a, k: enc.k, w: enc.w, v: dec.w, x: enc.x, r: xts ? enc.r : run,
    d: !xts && inverseSimd ? runInverse : dec.r, h: gh && gh.k, u: gcm && (simd ? simd.u : gh.u),
    inverseSimd: inverseSimd, forwardSimd: forwardSimd,
    inverseKey: dec.k,
    simdKey: simd ? simd.k : inverseSimd ? inverseSimd.k : forwardSimd && forwardSimd.k
  };
}
aesWasm.withInstances = wasm.withInstances;
aesWasm.instanceName = 'aes';
exports.aesWasm = aesWasm;
