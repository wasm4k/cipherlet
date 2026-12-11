'use strict';

function wipe(bytes) {
  if (typeof bytes.fill === 'function') bytes.fill(0);
  else for (var i = 0; i < bytes.length; i++) bytes[i] = 0;
}
/** @internal Clear a caller-owned workspace or private key snapshot. */
exports.wipe = wipe;

// All public operations consume complete messages. Only prepared key material
// needs to survive a switch; never capture the previous message or its output.
/** @internal Bind the synchronous methods of one live key to a shared slot. */
exports.attach = function (context, core, group, family, variant, release) {
  var bytes = core.bytes, buffer = bytes.buffer, aes = family === 'aes';
  var start, end, prepared, ghash, tableBytes = 0, live = true;
  if (aes) {
    // wasm/layout.h: public AES tables, forward/inverse keys, XTS keys, SIMD bitplanes.
    start = 8704;
    end = core.simd ? 11712 : variant ? 9760 : 9184;
    // A forward-only session initializes no inverse lookup tables. Upgrade
    // the saved public tables if an inverse session joins this workspace.
    tableBytes = core.inverseTables === false ? 4608 : start;
    if (!group.aesTables || group.aesTables.length < tableBytes)
      group.aesTables = new Uint8Array(bytes.subarray(0, tableBytes));
  } else {
    // HChaCha/HSalsa derive a per-message key from the original key at 224.
    start = variant ? 224 : 0;
    end = start + 32;
  }

  // Only these gaps are not overwritten by the incoming prepared state.
  var beforeKey = !aes && start ? bytes.subarray(0, start) : null;
  var unusedTables = aes && tableBytes < start ? bytes.subarray(tableBytes, start) : null;
  var scratch = bytes.subarray(end, 65536);
  // The slot remembers which public tables are resident, never a reference to a saved key.
  var identity = { tableBytes: tableBytes };
  function activate() {
    if (group.resident === identity) return;
    var haveTables = group.resident && group.resident.tableBytes >= tableBytes;
    group.resident = null;
    try {
      if (beforeKey) wipe(beforeKey);
      wipe(scratch);
      if (aes && !haveTables) {
        bytes.set(group.aesTables);
        if (group.aesTables.length < start) wipe(unusedTables);
      }
      bytes.set(prepared, start);
      if (ghash) bytes.set(ghash, 65536);
      if (core.afterRestore) core.afterRestore();
    } catch (error) {
      wipe(bytes);
      throw error;
    }
    group.resident = identity;
  }
  function bind(operation) {
    return function () {
      if (!live) throw new Error('destroyed');
      if (group.busy) throw new Error('instance memory already in use');
      group.busy = true;
      try {
        // Restoring a key may erase a workspace-backed argument before it is read.
        for (var i = 0; i < arguments.length; i++) {
          if (arguments[i] && arguments[i].buffer === buffer) throw new Error('argument aliases instance memory');
        }
        activate();
        return operation.apply(null, arguments);
      } finally {
        group.busy = false;
      }
    };
  }
  function forget() {
    if (prepared) wipe(prepared);
    if (ghash) wipe(ghash);
    prepared = ghash = null;
  }
  try {
    prepared = new Uint8Array(bytes.subarray(start, end));
    if (aes && core.h) ghash = new Uint8Array(bytes.subarray(65536));
    Object.keys(context).forEach(function (name) {
      if (name !== 'destroy' && typeof context[name] === 'function') context[name] = bind(context[name]);
    });
    context.destroy = function () {
      if (!live) return;
      if (group.busy) throw new Error('instance memory already in use');
      group.busy = true;
      try {
        if (group.resident === identity) {
          wipe(bytes);
          group.resident = null;
        }
        forget();
        live = false;
        if (--group.count === 0) {
          group.aesTables = null;
          release();
        }
      } finally {
        group.busy = false;
      }
    };
    group.count++;
    group.resident = identity;
    return context;
  } catch (error) {
    forget();
    throw error;
  }
};
