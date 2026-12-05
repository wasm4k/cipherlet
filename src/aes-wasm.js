'use strict';

var wasmCode = require('./prepare.js');

/**
 * Wasm backend for AES and AES-XTS. Requires the selected scalar modules;
 * optional SIMD modules fall back to scalar during synchronous setup.
 * @type {import('./aes').AESBackend}
 */
exports.aesWasm = function (options, xts) {
  var modules = options.modules;
  if (!modules || typeof WebAssembly !== 'object') throw new Error('Wasm modules required');
  var gcm = !xts && options.gcm !== false, pages = gcm ? 2 : 1;
  var memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
  var buffer = memory.buffer, b = new Uint8Array(buffer), words = new Uint32Array(buffer), IV = 9184;
  function instance(bytes) {
    if (!wasmCode.valid(bytes) || bytes.byteLength > 4096) throw new Error('Wasm module size');
    return new WebAssembly.Instance(wasmCode.module(bytes), { e: { m: memory } }).exports;
  }
  function optional(bytes) {
    if (!bytes) return null;
    if (!wasmCode.valid(bytes) || bytes.byteLength > 4096) throw new Error('Wasm module size');
    return wasmCode.supported(bytes) ? instance(bytes) : null;
  }
  var enc = instance(modules.aes), dec = instance(modules.inverse);
  var gh = gcm ? instance(modules.ghash) : null;
  var ctr = xts ? null : instance(modules.ctr);
  var simd = xts ? null : optional(modules.ctrSimd);
  var inverseSimd = optional(modules.inverseSimd);
  var forwardSimd = xts ? optional(modules.forwardSimd) : null;
  var counterRun = simd ? runCounter : ctr && ctr.r;
  var core = { a: enc.a, t: function () { enc.t(); dec.t(); }, k: enc.k,
    w: enc.w, v: dec.w, x: enc.x, r: xts ? enc.r : run,
    d: !xts && inverseSimd ? runInverse : dec.r, h: gh && gh.k, u: gcm && (simd ? simd.u : gh.u) };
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
    buffer: buffer, core: core, backend: 'wasm', simd: !!(simd || inverseSimd || forwardSimd),
    inverseSimd: inverseSimd, forwardSimd: forwardSimd,
    finishKey: function (rounds) {
      dec.k(rounds);
      if (simd) simd.k(rounds);
      else if (inverseSimd) inverseSimd.k(rounds);
      else if (forwardSimd) forwardSimd.k(rounds);
    }
  };
};
