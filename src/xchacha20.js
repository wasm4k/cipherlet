'use strict';

var createChaCha20 = require('./chacha20.js').createChaCha20;

/**
 * Prepare XChaCha20 and XChaCha20-Poly1305 with 24-byte nonces.
 * Reuses the ChaCha modules and one fixed 64 KiB page at any capacity; all calls are synchronous.
 * @param {Uint8Array} key A 32-byte key, copied during setup.
 * @param {import('./xchacha20').ChaCha20Options} options Backend, modules and capacity.
 * @returns {import('./xchacha20').XChaCha20} Reusable context; destroy after use.
 */
exports.createXChaCha20 = function (key, options) {
  return createChaCha20(key, options, extendedNonce);
};

// Per-message subkey derivation belongs to the extended-nonce algorithm.
function extendedNonce(b, w, core) {
  function nonce24Wasm(nonce) {
    if (nonce.length !== 24) throw new Error('nonce length');
    b.set(nonce, 32); core.h();
  }
  function nonce24(nonce) {
    if (nonce.length !== 24) throw new Error('nonce length');
    var i, counter = (nonce[0] | (nonce[1] << 8) | (nonce[2] << 16) | (nonce[3] << 24)) >>> 0;
    for (i = 0; i < 8; i++) w[i] = w[56 + i];
    for (i = 0; i < 12; i++) b[32 + i] = nonce[4 + i];
    clear(); core.r(64, 64, counter);
    // HChaCha omits feed-forward. Subtract the original first/last rows
    // from a zero-input ChaCha block, reusing the audited scalar core.
    w[0] = w[16] - 0x61707865; w[1] = w[17] - 0x3320646e;
    w[2] = w[18] - 0x79622d32; w[3] = w[19] - 0x6b206574;
    w[4] = w[28] - counter; w[5] = w[29] - w[8];
    w[6] = w[30] - w[9]; w[7] = w[31] - w[10];
    w[8] = 0;
    for (i = 0; i < 8; i++) b[36 + i] = nonce[16 + i];
    clear();
  }
  function clear() { for (var i = 64; i < 128; i++) b[i] = 0; }
  return core.h ? nonce24Wasm : nonce24;
}
