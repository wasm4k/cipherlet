'use strict';

var wasmCode = require('./prepare.js');

/**
 * Wasm backend for ChaCha20/XChaCha20; optional SIMD retains the scalar fallback.
 * @type {import('./chacha20').ChaCha20Backend}
 */
exports.chachaWasm = function (options) {
  var modules = options.modules, useSimd = false;
  if (!modules || typeof WebAssembly !== 'object') throw new Error('Wasm modules required');
  if (!wasmCode.valid(modules.chacha) || modules.chacha.byteLength > 4096) throw new Error('Wasm module size');
  var simdBytes = modules.chachaSimd;
  if (simdBytes) {
    if (!wasmCode.valid(simdBytes) || simdBytes.byteLength > 4096) throw new Error('Wasm module size');
    useSimd = wasmCode.supported(simdBytes);
  }
  var memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
  var scalar = new WebAssembly.Instance(wasmCode.module(modules.chacha), { e: { m: memory } }).exports;
  var accelerated = useSimd && new WebAssembly.Instance(wasmCode.module(simdBytes), { e: { m: memory } }).exports;
  function run(p, n, counter) {
    if (n < 256) scalar.r(p, n, counter);
    else accelerated.r(p, n, counter);
  }
  return {
    bytes: new Uint8Array(memory.buffer), words: new Uint32Array(memory.buffer), backend: 'wasm', simd: useSimd,
    r: useSimd ? run : scalar.r, k: scalar.k, u: scalar.u, f: scalar.f, h: scalar.h, b: scalar.b
  };
};
