'use strict';

var wasmCode = require('./prepare.js');
var shared = require('./wasm-shared.js');
var activeMemories;

// One exclusive context or one group of cooperating contexts per caller-owned
// memory. No idle instances or keys are retained here.
exports.withInstances = function (initialize, key, options, capacity, variant) {
  if (options.modules !== undefined) throw new Error('choose modules or instances');
  var instances = options.instances, primary = instances && instances[this.instanceName];
  if (typeof WebAssembly !== 'object' || !(primary instanceof WebAssembly.Instance))
    throw new Error('Wasm instance required: ' + this.instanceName);
  var memory = instances.memory === undefined ? primary.exports.memory : instances.memory;
  if (!(memory instanceof WebAssembly.Memory)) throw new Error('supply the imported instance memory');
  var buffer = memory.buffer;
  if (!(buffer instanceof ArrayBuffer) || buffer.resizable === true) throw new Error('fixed unshared Wasm memory required');
  if (key.buffer === buffer) throw new Error('key aliases instance memory');
  var mode = instances.mode;
  if (mode !== undefined && mode !== 'exclusive' && mode !== 'shared') throw new Error('unknown instance mode');
  if (!activeMemories) activeMemories = new WeakMap();
  var group = activeMemories.get(memory);
  if (group && (mode !== 'shared' || group === true || group.busy)) throw new Error('instance memory already in use');
  if (mode === 'shared') {
    if (!group) group = { count: 0, busy: false, resident: null, aesTables: null };
    group.busy = true;
  }
  activeMemories.set(memory, group || true);
  var bytes;
  function clear(target) {
    // Mark the memory as touched only after every requested kernel was checked.
    bytes = target;
    if (group) group.resident = null;
    shared.wipe(target);
  }
  try {
    var core = this(options, variant, { memory: memory, instances: instances, clear: clear });
    if (group) core.shared = true;
    var context = initialize(key, options, capacity, variant, core);
    if (group) return shared.attach(context, core, group, this.instanceName, variant, function () {
      activeMemories.delete(memory);
    });
    var destroy = context.destroy, live = true;
    context.destroy = function () {
      if (!live) return; // An old handle must never wipe the next key.
      destroy();
      live = false;
      activeMemories.delete(memory);
    };
    return context;
  } catch (error) {
    try { if (bytes) clear(bytes); }
    finally { if (!group || !group.count) activeMemories.delete(memory); }
    throw error;
  } finally {
    if (group) group.busy = false;
  }
};

/** @internal Resolve required scalar and optional SIMD kernels for one context. */
exports.kernels = function (options, pages, owner) {
  var modules = options.modules;
  if (typeof WebAssembly !== 'object' || (!owner && !modules)) throw new Error('Wasm modules required');
  var memory = owner ? owner.memory : new WebAssembly.Memory({ initial: pages, maximum: pages });
  if (owner && memory.buffer.byteLength !== pages * 65536) throw new Error('wrong instance memory size');
  function get(name, requiredExports, optional) {
    if (owner) {
      var instance = owner.instances[name];
      if (optional && instance === undefined) return null;
      if (!(instance instanceof WebAssembly.Instance)) throw new Error('Wasm instance required: ' + name);
      var functions = instance.exports;
      if (functions.memory === undefined && owner.instances.memory === undefined)
        throw new Error('supply the imported instance memory: ' + name);
      if (functions.memory !== undefined && functions.memory !== memory)
        throw new Error('instances must import the same memory: ' + name);
      for (var i = 0; i < requiredExports.length; i++) {
        if (typeof functions[requiredExports.charAt(i)] !== 'function') throw new Error('wrong Wasm exports: ' + name);
      }
      return functions;
    }
    var bytes = modules[name];
    if (optional && !bytes) return null;
    if (!wasmCode.valid(bytes) || bytes.byteLength > 4096) throw new Error('Wasm module size');
    if (optional && !wasmCode.supported(bytes)) return null;
    return new WebAssembly.Instance(wasmCode.module(bytes), { e: { m: memory } }).exports;
  }
  return { buffer: memory.buffer, get: get };
};
