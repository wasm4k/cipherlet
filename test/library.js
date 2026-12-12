'use strict';

// Test and benchmark fixtures select both backends by name. Production callers
// import their selected backend directly; this harness is never packaged.
var aes = require('../src/aes.js');
var xts = require('../src/aes-xts.js');
var chacha = require('../src/chacha20.js');
var xchacha = require('../src/xchacha20.js');
var salsa = require('../src/salsa20.js');
var xsalsa = require('../src/xsalsa20.js');
var aesJS = require('../src/aes-js.js').aesJS;
var aesWasm = require('../src/aes-wasm.js').aesWasm;
var aesSessions = require('../src/aes-wasm-session.js');
var chachaJS = require('../src/chacha-js.js').chachaJS;
var chachaWasm = require('../src/chacha-wasm.js').chachaWasm;
var salsaJS = require('../src/salsa-js.js').salsaJS;
var salsaWasm = require('../src/salsa-wasm.js').salsaWasm;

function select(factory, javascript, wasm) {
  return function (key, options) {
    options = options || {};
    var selected = {}, name, backend = options.backend || 'auto';
    if (backend !== 'auto' && backend !== 'wasm' && backend !== 'js') throw new Error('backend');
    for (name in options) if (Object.prototype.hasOwnProperty.call(options, name)) selected[name] = options[name];
    selected.backend = backend === 'js' || (backend === 'auto' &&
      (!options.modules || typeof WebAssembly !== 'object')) ? javascript : wasm;
    return factory(key, selected);
  };
}

exports.createAES = select(aes.createAES, aesJS, aesWasm);
exports.createAESCipher = aesSessions.createAESCipher;
exports.createAESDecipher = aesSessions.createAESDecipher;
exports.createAESXTS = select(xts.createAESXTS, aesJS, aesWasm);
exports.createChaCha20 = select(chacha.createChaCha20, chachaJS, chachaWasm);
exports.createXChaCha20 = select(xchacha.createXChaCha20, chachaJS, chachaWasm);
exports.createSalsa20 = select(salsa.createSalsa20, salsaJS, salsaWasm);
exports.createXSalsa20 = select(xsalsa.createXSalsa20, salsaJS, salsaWasm);
exports.prepareModules = require('../src/prepare.js').prepareModules;
