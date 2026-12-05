'use strict';

/**
 * Prepare XSalsa20 and NaCl/libsodium-compatible secretbox in one fixed 64 KiB page.
 * @param {Uint8Array} key A 32-byte key, copied during synchronous setup.
 * @param {import('./xsalsa20').Salsa20Options} [options] Fixed capacity and backend modules.
 * @returns {import('./xsalsa20').XSalsa20} Reusable stream and authenticated-encryption context.
 */
exports.createXSalsa20 = function (key, options) { return require('./salsa.js')(key, options, true); };
