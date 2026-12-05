'use strict';

var wasmCode = require('./wasm.js');

/**
 * Compile Wasm binaries synchronously for reuse across independent key contexts.
 * @type {typeof import('./prepare').prepareModules}
 */
exports.prepareModules = wasmCode.prepare;
