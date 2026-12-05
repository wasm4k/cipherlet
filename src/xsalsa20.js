'use strict';

var createSalsa20 = require('./salsa20.js').createSalsa20;

/**
 * Prepare XSalsa20 and NaCl/libsodium-compatible secretbox in one fixed 64 KiB page.
 * @param {Uint8Array} key A 32-byte key, copied during synchronous setup.
 * @param {import('./xsalsa20').Salsa20Options} options Fixed capacity and backend modules.
 * @returns {import('./xsalsa20').XSalsa20} Reusable stream and authenticated-encryption context.
 */
exports.createXSalsa20 = function (key, options) {
  return createSalsa20(key, options, extendedNonce);
};

// Per-message subkey derivation belongs to the extended-nonce algorithm.
function extendedNonce(b, w, core) {
  function nonce(n) {
    if (n.length !== 24) throw new Error('nonce length');
    var i, low, high;
    for (i = 0; i < 8; i++) w[i] = w[56 + i];
    for (i = 0; i < 16; i++) b[32 + i] = n[i];
    low = w[10]; high = w[11]; clear(); core.r(64, 64, low, high);
    w[0] = w[16] - 0x61707865; w[1] = w[21] - 0x3320646e;
    w[2] = w[26] - 0x79622d32; w[3] = w[31] - 0x6b206574;
    w[4] = w[22] - w[8]; w[5] = w[23] - w[9];
    w[6] = w[24] - low; w[7] = w[25] - high;
    for (i = 0; i < 8; i++) b[32 + i] = n[16 + i];
    clear();
  }
  function nonce24Wasm(n) {
    if (n.length !== 24) throw new Error('nonce length');
    b.set(n, 32); core.h();
  }
  function clear() { for (var i = 64; i < 128; i++) b[i] = 0; }
  return core.h ? nonce24Wasm : nonce;
}
