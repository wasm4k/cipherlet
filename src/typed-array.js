'use strict';

// `instanceof Uint8Array` rejects views created in another realm. The tag and
// byte-width checks keep the public key contract while accepting those views.
module.exports = function isUint8Array(value) {
  var tag, view;
  if (value === null || typeof value !== 'object') return false;
  tag = Object.prototype.toString.call(value);
  if (tag !== '[object Uint8Array]') return false;
  view = typeof ArrayBuffer === 'function' && typeof ArrayBuffer.isView === 'function' ?
    ArrayBuffer.isView(value) : true;
  return view && value.BYTES_PER_ELEMENT === 1 &&
    typeof value.length === 'number' && typeof value.byteLength === 'number' &&
    typeof value.byteOffset === 'number' && value.buffer !== undefined;
};
