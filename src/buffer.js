'use strict';

// Fixed in-place windows with preallocated output views and unaligned input copies.
/** @internal Prepare fixed windows and transfers without new data buffers. */
module.exports = function (b, w, capacity, DATA, size) {
  var buffer = b.buffer, chunks = [], i;
  var limit = Math.min(size + 16, buffer.byteLength - DATA);
  var span = Math.min(size, capacity), payload = new Uint8Array(buffer, DATA, span);
  // At span or above, copy() uses payload instead of the chunk views.
  for (i = 0; i + 4096 < span; i += 4096) chunks.push(new Uint8Array(buffer, DATA + i, 4096));
  function load(input, pos, n) {
    if (pos === 0 && input.length <= limit) { b.set(input, DATA); return; }
    // A temporary view shares the caller's buffer and enables the native bulk copy.
    if (n >= 256) { b.set(input.subarray(pos, pos + n), DATA); return; }
    var j = 0, p = 0, q = 0, end = 0;
    // AAD/IVs can exceed the message capacity; preserve wide external offsets.
    if (pos > 2147483647 - n) {
      for (; j < n; j++) b[DATA + j] = input[pos + j];
      return;
    }
    pos = pos | 0; n = n | 0; end = (n - 31) | 0;
    // Pack external bytes; compute the aligned destination word index once.
    for (; (j | 0) < (end | 0); j = (j + 32) | 0) {
      p = ((DATA + j) >>> 2); q = (pos + j) | 0;
      w[(p + 0) | 0] = input[(q + 0) | 0] | input[(q + 1) | 0] << 8 | input[(q + 2) | 0] << 16 | input[(q + 3) | 0] << 24;
      w[(p + 1) | 0] = input[(q + 4) | 0] | input[(q + 5) | 0] << 8 | input[(q + 6) | 0] << 16 | input[(q + 7) | 0] << 24;
      w[(p + 2) | 0] = input[(q + 8) | 0] | input[(q + 9) | 0] << 8 | input[(q + 10) | 0] << 16 | input[(q + 11) | 0] << 24;
      w[(p + 3) | 0] = input[(q + 12) | 0] | input[(q + 13) | 0] << 8 | input[(q + 14) | 0] << 16 | input[(q + 15) | 0] << 24;
      w[(p + 4) | 0] = input[(q + 16) | 0] | input[(q + 17) | 0] << 8 | input[(q + 18) | 0] << 16 | input[(q + 19) | 0] << 24;
      w[(p + 5) | 0] = input[(q + 20) | 0] | input[(q + 21) | 0] << 8 | input[(q + 22) | 0] << 16 | input[(q + 23) | 0] << 24;
      w[(p + 6) | 0] = input[(q + 24) | 0] | input[(q + 25) | 0] << 8 | input[(q + 26) | 0] << 16 | input[(q + 27) | 0] << 24;
      w[(p + 7) | 0] = input[(q + 28) | 0] | input[(q + 29) | 0] << 8 | input[(q + 30) | 0] << 16 | input[(q + 31) | 0] << 24;
    }
    for (; (j | 0) < (n | 0); j = (j + 1) | 0) b[(DATA + j) | 0] = input[(pos + j) | 0] | 0;
  }
  function copy(out, n, offset) {
    offset = offset || 0;
    var j = 0, p, q;
    if (n >= span) { out.set(payload, offset); j = span; }
    // Avoid a large byte-copy tail at any length using a bounded private view.
    else if (n >= 256 && n % 4096 >= 256) {
      out.set(new Uint8Array(buffer, DATA, n), offset); return n;
    } else for (; j + 4096 <= n; j += 4096) out.set(chunks[j / 4096], offset + j);
    for (; j + 8 <= n; j += 8) {
      p = DATA + j; q = offset + j;
      out[q] = b[p]; out[q + 1] = b[p + 1]; out[q + 2] = b[p + 2]; out[q + 3] = b[p + 3];
      out[q + 4] = b[p + 4]; out[q + 5] = b[p + 5]; out[q + 6] = b[p + 6]; out[q + 7] = b[p + 7];
    }
    for (; j < n; j++) out[offset + j] = b[DATA + j];
    return n;
  }
  function shift(input, out, n, from, to) {
    // A forward output overlapping unread input needs one external memmove.
    var start = input.byteOffset + from, dest = out.byteOffset + to;
    if (input.buffer === out.buffer && dest > start && dest < start + n) {
      if (from === 0 && n === input.length) out.set(input, to);
      else for (var left = n, take; left > 0; left -= take) {
        // set handles overlap within a window. Visit windows backward to
        // preserve unread input, keeping every temporary view within 64 KiB.
        take = Math.min(left, 65536);
        out.set(input.subarray(from + left - take, from + left), to + left - take);
      }
      return true;
    }
    return false;
  }
  function source(input, out, n) { return shift(input, out, n, 0, 0) ? out : input; }
  return { data: DATA, size: size, load: load, copy: copy, source: source, shift: shift };
};
