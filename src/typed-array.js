'use strict';

// `instanceof Uint8Array` rejects views created in another realm. The tag and
// byte-width checks keep the public key contract while accepting those views.
module.exports = function isUint8Array(value) {
  return value !== null && typeof value === 'object' &&
    Object.prototype.toString.call(value) === '[object Uint8Array]' &&
    value.BYTES_PER_ELEMENT === 1 &&
    typeof value.length === 'number' &&
    typeof value.byteLength === 'number' &&
    typeof value.byteOffset === 'number' && value.buffer !== undefined;
};
