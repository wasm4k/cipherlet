'use strict';

var wasmCode = require('./prepare.js');

function wipe(bytes) {
  if (typeof bytes.fill === 'function') bytes.fill(0);
  else for (var i = 0; i < bytes.length; i++) bytes[i] = 0;
}

// Caller-owned instances have no runtime ownership tracking. Reusing their
// memory across live contexts is the caller's responsibility.
exports.withInstances = function (initialize, key, options, capacity, variant) {
  var instances = options.instances, primary = instances[this.instanceName];
  var memory = instances.memory === undefined ? primary.exports.memory : instances.memory;
  var bytes;
  function clear(target) {
    // Remember touched memory so a failed key setup still erases it.
    bytes = target;
    wipe(target);
  }
  try {
    var core = this(options, variant, { memory: memory, instances: instances, clear: clear });
    return initialize(key, options, capacity, variant, core);
  } catch (error) {
    if (bytes) clear(bytes);
    throw error;
  }
};

/** @internal Resolve scalar and optional SIMD kernels for one context. */
exports.kernels = function (options, pages, owner) {
  var modules = options.modules;
  if (typeof WebAssembly !== 'object' || (!owner && !modules)) throw new Error('Wasm modules required');
  var memory = owner ? owner.memory : new WebAssembly.Memory({ initial: pages, maximum: pages });
  function get(name, optional) {
    if (owner) {
      var instance = owner.instances[name];
      if (optional && instance === undefined) return null;
      return instance.exports;
    }
    var bytes = modules[name];
    if (optional && !bytes) return null;
    if (bytes.byteLength > 4096) throw new Error('Wasm module size');
    if (optional && !wasmCode.supported(bytes)) return null;
    try {
      return new WebAssembly.Instance(wasmCode.module(bytes), { e: { m: memory } }).exports;
    } catch (error) {
      // A prior module may already have initialized data in this shared page.
      wipe(new Uint8Array(memory.buffer));
      throw error;
    }
  }
  return { buffer: memory.buffer, get: get };
};
