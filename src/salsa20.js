'use strict';

/**
 * Prepare Salsa20/20 with a 32-byte key and 8-byte nonces in one fixed 64 KiB page.
 * @param {Uint8Array} key Key copied during synchronous setup.
 * @param {import('./salsa20').Salsa20Options} [options] Fixed capacity and backend modules.
 * @returns {import('./salsa20').Salsa20} Reusable raw stream context.
 */
exports.createSalsa20 = function (key, options) { return require('./salsa.js')(key, options, false); };
