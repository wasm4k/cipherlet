'use strict';

var createChaCha20 = require('./chacha.js');

/**
 * Prepare XChaCha20 and XChaCha20-Poly1305 with 24-byte nonces.
 * Reuses the ChaCha modules and one fixed 64 KiB page at any capacity; all calls are synchronous.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./xchacha20').ChaCha20Options} [options] Backend, modules and capacity.
 * @returns {import('./xchacha20').XChaCha20} Reusable context; destroy after use.
 */
exports.createXChaCha20 = function (key, options) {
  return createChaCha20(key, options, true);
};
