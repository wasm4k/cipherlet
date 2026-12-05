'use strict';

var wasmCode = require('./prepare.js');

/**
 * Wasm backend for Salsa20/XSalsa20; optional SIMD retains the scalar fallback.
 * @type {import('./salsa20').Salsa20Backend}
 */
exports.salsaWasm = function (options) {
  var modules = options.modules, memory, core, useSimd = false;
  if (!modules || typeof WebAssembly !== 'object') throw new Error('Wasm modules required');
  if (!wasmCode.valid(modules.salsa) || modules.salsa.byteLength > 4096) throw new Error('Wasm module size');
  memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
  core = new WebAssembly.Instance(wasmCode.module(modules.salsa), { e: { m: memory } }).exports;
  if (modules.salsaSimd) {
    if (!wasmCode.valid(modules.salsaSimd) || modules.salsaSimd.length > 4096) throw new Error('Wasm module size');
    useSimd = wasmCode.supported(modules.salsaSimd);
    if (useSimd) {
      var scalar = core, accelerated = new WebAssembly.Instance(wasmCode.module(modules.salsaSimd), { e: { m: memory } }).exports;
      core = { r: function (p, n, low, high) {
        if (n < 256) { scalar.r(p, n, low, high); return; }
        var body = n - n % 256, nextLow = low + body / 64;
        accelerated.r(p, body, low, high);
        if (body < n) scalar.r(p + body, n - body, nextLow >>> 0, (high + Math.floor(nextLow / 4294967296)) >>> 0);
      }, k: scalar.k, u: scalar.u, f: scalar.f, h: scalar.h, b: scalar.b, z: scalar.z, c: scalar.c };
    }
  }
  return { buffer: memory.buffer, core: core, backend: 'wasm', simd: useSimd };
};
