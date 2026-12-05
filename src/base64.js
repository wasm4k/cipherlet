'use strict';

/**
 * Decode a generated package payload without host-specific decoding APIs.
 * @internal Only the package generator supplies text and its exact byte length.
 * @param {string} text Base64-encoded Wasm bytes.
 * @param {number} length Decoded byte length.
 * @returns {Uint8Array} Independent bytes; no Wasm compilation or initialization.
 */
module.exports = function decodeBase64(text, length) {
  var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var output = new Uint8Array(length);
  var value = 0, bits = 0, position = 0, i;
  for (i = 0; position < length; i++) {
    value = (value << 6) | alphabet.indexOf(text.charAt(i));
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      output[position++] = (value >>> bits) & 255;
    }
  }
  return output;
};
