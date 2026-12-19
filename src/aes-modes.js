'use strict';

// Additional modes reuse prepared AES tables, round keys and fixed storage.
/** @internal Attach key wrapping and CCM to an explicitly prepared AES context. */
module.exports = function (context, b, w, core, DATA, nr, ready, copyOut, clear, io, crypt, counterAt) {
  var IV = 9184, HS = 9200, MASK = 9232, S = 9248, COUNTER = 9280, MAC = 9328, TAG = 9344;
  function enc(p) { core.r(p, 16, nr, 0, 128); }
  function move(to, from, n) { for (var i = 0; i < n; i++) b[to + i] = b[from + i]; }
  function putBE(p, n, value) { for (var i = n - 1; i >= 0; i--) { b[p + i] = value % 256; value = Math.floor(value / 256); } }
  function xorCount(t) {
    w[(S + 4) / 4] ^= (t >>> 24) | ((t >>> 8) & 65280) | ((t << 8) & 16711680) | (t << 24);
  }
  function wrap(input, output, padded) {
    var n = input.length, length = padded ? Math.ceil(n / 8) * 8 : n, count = length / 8, i, j;
    ready(n, output, length + 8);
    if (!n || length + 8 > io.size || (!padded && (n < 16 || n % 8))) throw new Error('key wrap length');
    b.set(input, DATA + 8);
    if (core.a) core.a(DATA, n, padded ? 1 : 0);
    else {
      clear(DATA + 8 + n, length - n);
      if (padded) { b[S] = 0xa6; b[S + 1] = 0x59; b[S + 2] = 0x59; b[S + 3] = 0xa6; putBE(S + 4, 4, n); }
      else for (i = 0; i < 8; i++) b[S + i] = 0xa6;
    }
    if (count === 1) { move(S + 8, DATA + 8, 8); enc(S); move(DATA, S, 16); }
    else if (core.w) { move(DATA, S, 8); core.w(DATA, length, nr); }
    else {
      for (j = 0; j < 6; j++) for (i = 1; i <= count; i++) {
        move(S + 8, DATA + i * 8, 8); enc(S); xorCount(count * j + i); move(DATA + i * 8, S + 8, 8);
      }
      move(DATA, S, 8);
    }
    return copyOut(output, length + 8);
  }
  function unwrap(input, output, padded) {
    var length = input.length - 8, count = length / 8, i, j, bad = 0, n = length;
    ready(padded ? length - 7 : length, output, Math.max(0, length));
    if (input.length > io.size || input.length % 8 || input.length < (padded ? 16 : 24)) throw new Error('key wrap length');
    b.set(input, DATA); clear(IV, 16); move(S, DATA, 8);
    if (count === 1) { move(S + 8, DATA + 8, 8); core.d(S, 16, nr); move(DATA + 8, S + 8, 8); }
    else if (core.v) { core.v(DATA, length, nr); move(S, DATA, 8); }
    else for (j = 5; j >= 0; j--) for (i = count; i >= 1; i--) {
      xorCount(count * j + i); move(S + 8, DATA + i * 8, 8); core.d(S, 16, nr); move(DATA + i * 8, S + 8, 8);
    }
    if (padded) {
      bad = (b[S] ^ 0xa6) | (b[S + 1] ^ 0x59) | (b[S + 2] ^ 0x59) | (b[S + 3] ^ 0xa6);
      n = b[S + 4] * 16777216 + (b[S + 5] << 16) + (b[S + 6] << 8) + b[S + 7];
      bad |= (n <= length - 8 || n > length) ? 1 : 0;
      for (i = 0; i < 7; i++) bad |= b[DATA + 8 + length - 1 - i] & -(i < length - n);
    } else for (i = 0; i < 8; i++) bad |= b[S + i] ^ 0xa6;
    clear(S, 16);
    if (bad) { clear(DATA, input.length); return -1; }
    // Authenticated length is known only after unwrapping.
    try { ready(n, output, n); } catch (error) { clear(DATA, input.length); throw error; }
    move(DATA, DATA + 8, n); return copyOut(output, n);
  }
  /**
   * Wrap raw key bytes with RFC 3394 AES-KW and its default integrity value.
   * @param {Uint8Array} input At least 16 bytes, a multiple of 8, bounded by wrapCapacity.
   * @param {Uint8Array} output Destination of at least input.length + 8 bytes.
   * @returns {number} Wrapped length. Arbitrary input/output overlap is supported.
   */
  context.kwWrap = function (input, output) { return wrap(input, output, false); };
  /**
   * Unwrap RFC 3394 AES-KW after checking its integrity value.
   * @param {Uint8Array} input 24..53248 bytes and a multiple of 8; the recovered key must fit capacity.
   * @param {Uint8Array} output Destination of at least input.length - 8 bytes.
   * @returns {number} Key length, or -1 on integrity failure with output untouched.
   */
  context.kwUnwrap = function (input, output) { return unwrap(input, output, false); };
  /**
   * Wrap nonempty raw key bytes with RFC 5649 AES-KWP.
   * @param {Uint8Array} input Nonempty key bytes bounded by wrapCapacity.
   * @param {Uint8Array} output Destination of at least ceil(input.length/8)*8 + 8 bytes.
   * @returns {number} Wrapped length, including padding and integrity value.
   */
  context.kwpWrap = function (input, output) { return wrap(input, output, true); };
  /**
   * Unwrap RFC 5649 AES-KWP and validate its integrity value, length and padding.
   * @param {Uint8Array} input 16..53248 bytes and a multiple of 8; the recovered key must fit capacity.
   * @param {Uint8Array} output Destination of at least input.length - 8 bytes.
   * @returns {number} Unpadded key length, or -1 on failure with output untouched.
   */
  context.kwpUnwrap = function (input, output) { return unwrap(input, output, true); };

  function counter(nonce) {
    clear(IV, 16); b[IV] = 14 - nonce.length; b.set(nonce, IV + 1);
  }
  function tagBytes(bits) {
    var t = bits === undefined ? 16 : bits / 8;
    if (t !== (t | 0) || t < 4 || t > 16 || t % 2) throw new Error('CCM tag length');
    return t;
  }
  function start(nonce, n, aad, t) {
    var l = 15 - nonce.length, a = aad ? aad.length : 0;
    if (l < 2 || l > 8) throw new Error('CCM nonce length');
    if (l < 4 && n >= Math.pow(256, l)) throw new Error('CCM message length');
    counter(nonce);
    if (core.ccmPayload) { move(COUNTER, IV, 16); b[COUNTER + 15] = 1; }
    move(MASK, IV, 16); enc(MASK);
    move(S, IV, 16); b[S] |= (a ? 64 : 0) | ((t - 2) << 2); putBE(S + 16 - l, l, n); enc(S); move(IV, S, 16);
    if (a) {
      clear(S, 16);
      var prefix = a < 65280 ? 2 : a <= 4294967295 ? 6 : 10, at, pos, size, chunk = io.size;
      if (prefix > 2) { b[S] = 255; b[S + 1] = prefix === 6 ? 254 : 255; }
      putBE(S + (prefix > 2 ? 2 : 0), prefix > 2 ? prefix - 2 : 2, a);
      pos = Math.min(a, 16 - prefix);
      for (at = 0; at < pos; at++) b[S + prefix + at] = aad[at];
      core.r(S, 16, nr, 3, 128);
      while (pos < a) {
        size = Math.min(chunk, a - pos);
        io.load(aad, pos, size);
        clear(DATA + size, (16 - size % 16) % 16); core.r(DATA, Math.ceil(size / 16) * 16, nr, 3, 128); pos += size;
      }
    }
    return t;
  }
  function mac(n) {
    clear(DATA + n, (16 - n % 16) % 16); core.r(DATA, Math.ceil(n / 16) * 16, nr, 3, 128);
  }
  function finish() {
    for (var i = 0; i < 16; i++) b[HS + i] = b[IV + i] ^ b[MASK + i];
  }
  function payload(input, output, n, decrypt) {
    if (n > io.size) input = io.source(input, output, n);
    for (var pos = 0, take; pos < n; pos += take) {
      take = Math.min(io.size, n - pos);
      io.load(input, pos, take);
      core.ccmPayload(take, nr, pos / 16, decrypt);
      copyOut(output, take, pos);
    }
    finish();
  }
  /**
   * Encrypt AES-CCM and append its authentication tag.
   * @param {Uint8Array} nonce Unique 7..13-byte nonce; length limits the message size.
   * @param {Uint8Array} input Plaintext bounded by capacity and the nonce-dependent length field.
   * @param {Uint8Array} output Destination of at least input.length + tagLength/8 bytes.
   * @param {Uint8Array} [aad] Additional authenticated bytes, empty by default.
   * @param {number} [tagLength=128] Tag bits: 32, 48, 64, 80, 96, 112 or 128.
   * @returns {number} Ciphertext plus tag length.
   */
  context.ccmEncrypt = function (nonce, input, output, aad, tagLength) {
    var n = input.length, t = tagBytes(tagLength), i, pos, take;
    ready(n, output, n + t); start(nonce, n, aad, t);
    if (core.ccmPayload) payload(input, output, n, 0);
    else {
      for (pos = 0; pos < n; pos += take) {
        take = Math.min(io.size, n - pos); io.load(input, pos, take); mac(take);
      }
      finish(); counter(nonce); b[IV + 15] = 1;
      if (n <= io.size) { core.r(DATA, n, nr, 1, (15 - nonce.length) * 8); copyOut(output, n); }
      else crypt(input, output, n, (15 - nonce.length) * 8);
    }
    for (i = 0; i < t; i++) output[n + i] = b[HS + i];
    return n + t;
  };
  /**
   * Decrypt a complete AES-CCM message into output while computing its authentication tag.
   * Authentication failure does not restore or clear output, including aliased input.
   * @param {Uint8Array} nonce The encryption nonce, 7..13 bytes.
   * @param {Uint8Array} input Ciphertext followed by the authentication tag.
   * @param {Uint8Array} output Destination of at least input.length - tagLength/8 bytes. Use only after success.
   * @param {Uint8Array} [aad] Additional bytes matching encryption.
   * @param {number} [tagLength=128] Tag bits matching encryption.
   * @returns {number} Authenticated plaintext length.
   * @throws {Error} On authentication failure or a truncated tag. Discard output; it may contain unauthenticated plaintext.
   */
  context.ccmDecrypt = function (nonce, input, output, aad, tagLength) {
    var t = tagBytes(tagLength), n = input.length - t, i, bad = 0, pos, take, bits = (15 - nonce.length) * 8;
    ready(Math.max(0, n), output, Math.max(0, n));
    if (n < 0) throw new Error('CCM authentication failed');
    start(nonce, n, aad, t);
    // Save the tag before overlapping output or the source memmove can overwrite it.
    for (i = 0; i < t; i++) b[TAG + i] = input[n + i];
    if (core.ccmPayload) payload(input, output, n, 1);
    else {
      move(MAC, IV, 16); counter(nonce); b[IV + 15] = 1; move(COUNTER, IV, 16);
      if (n > io.size) input = io.source(input, output, n);
      for (pos = 0; pos < n; pos += take) {
        take = Math.min(io.size, n - pos); io.load(input, pos, take); counterAt(pos / 16, bits);
        core.r(DATA, take, nr, 1, bits); move(IV, MAC, 16); mac(take); move(MAC, IV, 16);
        copyOut(output, take, pos);
      }
      move(IV, MAC, 16); finish();
    }
    for (i = 0; i < t; i++) bad |= b[TAG + i] ^ b[HS + i];
    if (bad) { clear(DATA, Math.min(n, io.size)); throw new Error('CCM authentication failed'); }
    return n;
  };
};
