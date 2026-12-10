'use strict';

// Reconstruct the public Rijndael S-box. Reused Wasm instances do not replay
// the AES data segment after destroy() erases their imported memory.
module.exports = function (bytes) {
  var p = 1, q = 1, s;
  bytes[0] = 99;
  do {
    p = (p ^ (p << 1) ^ ((p >>> 7) * 283)) & 255;
    q ^= q << 1; q ^= q << 2; q ^= q << 4;
    q = (q ^ ((q & 128) ? 9 : 0)) & 255;
    s = q | (q << 8);
    bytes[p] = (s ^ (s >>> 4) ^ (s >>> 5) ^ (s >>> 6) ^ (s >>> 7) ^ 99) & 255;
  } while (p !== 1);
};
