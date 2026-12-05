'use strict';

/**
 * Prepare AES-XTS storage encryption with a distinct pair of AES keys.
 * @param {Uint8Array} key Concatenated data and tweak keys, 32 or 64 bytes total.
 * @param {import('./aes-xts').AESXTSOptions} [options] Fixed capacity and scalar AES modules.
 * @returns {import('./aes-xts').AESXTS} Synchronous storage cipher with ciphertext stealing.
 */
exports.createAESXTS = require('./xts.js');
