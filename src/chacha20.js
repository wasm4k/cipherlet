'use strict';

/**
 * Prepare IETF ChaCha20 and ChaCha20-Poly1305 in one fixed 64 KiB page.
 * @type {typeof import('./chacha20').createChaCha20}
 */
exports.createChaCha20 = require('./chacha.js');
