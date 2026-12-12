'use strict';

var wasm = require('./wasm-instances.js');
var seedSbox = require('./aes-sbox.js');

function backendFor(mode, encrypt) {
  var kind = mode === 'ctr' ? 'ctr' : mode === 'gcm' ? 'gcm' :
    ((mode === 'cbc' && !encrypt) || ((mode === 'kw' || mode === 'kwp') && !encrypt) ? 'inverse' : 'aes');

  function backend(options, xts, owner) {
    var supplied, name;
    if (options.modules) {
      supplied = options.modules;
      for (name in supplied) if (Object.prototype.hasOwnProperty.call(supplied, name) && name !== 'kernel')
        throw new Error('single AES operation accepts only the kernel module');
    }
    if (options.instances) {
      supplied = options.instances;
      for (name in supplied) if (Object.prototype.hasOwnProperty.call(supplied, name) &&
          name !== 'kernel' && name !== 'memory' && name !== 'mode')
        throw new Error('single AES operation accepts only the kernel instance');
    }
    var pages = mode === 'gcm' ? 2 : 1;
    var kernels = wasm.kernels(options, pages, owner);
    var required = kind === 'ctr' ? 'tkr' : kind === 'gcm' ? 'tkrhu' :
      kind === 'inverse' ? (mode === 'cbc' ? 'tlikd' : 'tlikdv') : 'tkrwmxa';
    var kernel = kernels.get('kernel', required);
    var bytes = new Uint8Array(kernels.buffer), words = new Uint32Array(kernels.buffer);

    if (owner) owner.clear(bytes);
    seedSbox(bytes);

    if (kind === 'inverse') {
      kernel.t();
      kernel.l();
    } else {
      kernel.t();
    }

    var run = kernel.r;
    if (kind === 'ctr') run = function (p, n, rounds, mode, bits) { kernel.r(p, n, rounds, bits); };

    return {
      bytes: bytes,
      words: words,
      backend: 'wasm',
      simd: false,
      inverseTables: kind === 'inverse',
      extraModes: mode === 'kw' || mode === 'kwp' || mode === 'cbc' && !encrypt,
      k: kernel.k,
      r: run,
      h: kernel.h,
      u: kernel.u,
      a: kernel.a,
      w: kernel.w,
      d: kernel.d,
      v: kernel.v,
      inverseKey: kernel.i
    };
  }

  backend.withInstances = wasm.withInstances;
  backend.instanceName = 'kernel';
  return backend;
}

/** @internal Open one exact AES Wasm module without optional fallback kernels. */
exports.backendFor = backendFor;
