'use strict';

var wasmCode = require('./prepare.js');

/**
 * Wasm backend for ChaCha20/XChaCha20; optional SIMD retains the scalar fallback.
 * @type {import('./chacha20').ChaCha20Backend}
 */
exports.chachaWasm = function (options) {
  var modules = options.modules, memory, core, useSimd = false;
  if (!modules || typeof WebAssembly !== 'object') throw new Error('Wasm modules required');
  if (!wasmCode.valid(modules.chacha) || modules.chacha.byteLength > 4096) throw new Error('Wasm module size');
  var simdBytes = modules.chachaSimd;
  if (simdBytes) {
    if (!wasmCode.valid(simdBytes) || simdBytes.byteLength > 4096) throw new Error('Wasm module size');
    useSimd = wasmCode.supported(simdBytes);
  }
  memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
  core = new WebAssembly.Instance(wasmCode.module(modules.chacha), { e: { m: memory } }).exports;
  if (useSimd) {
    var scalar = core, accelerated = new WebAssembly.Instance(wasmCode.module(simdBytes), { e: { m: memory } }).exports;
    core = { r: function (p, n, counter) {
      if (n < 256) scalar.r(p, n, counter);
      else accelerated.r(p, n, counter);
    }, k: scalar.k, u: scalar.u, f: scalar.f, h: scalar.h, b: scalar.b };
  }
  return { buffer: memory.buffer, core: core, backend: 'wasm', simd: useSimd };
};
