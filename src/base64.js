'use strict';

/**
 * Decode a generated package payload, with an ES5 fallback when atob is absent.
 * @internal Only the package generator supplies text and its exact byte length.
 * @param {string} text Base64-encoded Wasm bytes.
 * @param {number} length Decoded byte length.
 * @returns {Uint8Array} Independent bytes; no Wasm compilation or initialization.
 */
module.exports = function decodeBase64(text, length) {
  var output = new Uint8Array(length);
  var value = 0, bits = 0, position = 0, i, code, digit;
  if (typeof atob === 'function') {
    var binary = atob(text);
    for (i = 0; i < length; i++) output[i] = binary.charCodeAt(i);
    return output;
  }
  for (i = 0; position < length; i++) {
    // Generated input contains only the standard alphabet and terminal padding.
    // The exact byte length stops decoding before any padding character.
    code = text.charCodeAt(i);
    if (code >= 97) digit = code - 71;
    else if (code >= 65) digit = code - 65;
    else if (code >= 48) digit = code + 4;
    else digit = code === 43 ? 62 : 63;
    value = (value << 6) | digit;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      output[position++] = (value >>> bits) & 255;
    }
  }
  return output;
};
