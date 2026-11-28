'use strict';

// Handwritten ES5 over the same fixed buffer layout as scalar Wasm.
// Small byte-indexed AES tables avoid the large paired lookup tables.
// Table rounds follow the Rijndael specification. See NOTICE for reference credits.
/** @internal Create the scalar JavaScript backend over an existing fixed buffer. */
module.exports = function jsCore(buffer) {
  var b = new Uint8Array(buffer), u = new Uint32Array(buffer);
  var EK = 2176, DK = 2236, HS = 2300, H = 2304, GH = 16384;

  function xt(x) { return (x << 1) ^ ((x >>> 7) * 283); }
  function rot(x, n) { return (x << n) | (x >>> (32 - n)); }
  function swap(x) { return (x << 24) | ((x << 8) & 16711680) | ((x >>> 8) & 65280) | (x >>> 24); }
  function sub(x) { return b[x & 255] | (b[(x >>> 8) & 255] << 8) | (b[(x >>> 16) & 255] << 16) | (b[x >>> 24] << 24); }

  function tables() {
    var p = 1, q = 1, s, i, d, v;
    b[0] = 99;
    do {
      p = (p ^ xt(p)) & 255;
      q ^= q << 1; q ^= q << 2; q ^= q << 4;
      q = (q ^ ((q & 128) ? 9 : 0)) & 255;
      s = q | (q << 8);
      b[p] = (s ^ (s >>> 4) ^ (s >>> 5) ^ (s >>> 6) ^ (s >>> 7) ^ 99) & 255;
    } while (p !== 1);
    for (i = 0; i < 256; i++) {
      s = b[i]; d = xt(s); v = d | (s << 8) | (s << 16) | ((d ^ s) << 24);
      b[256 + s] = i;
      u[128 + i] = v; u[384 + i] = rot(v, 8);
      u[640 + i] = rot(v, 16); u[896 + i] = rot(v, 24);
    }
    for (i = 0; i < 256; i++) {
      s = b[256 + i]; p = xt(s); q = xt(p); d = xt(q);
      v = (d ^ q ^ p) | ((d ^ s) << 8) | ((d ^ q ^ s) << 16) | ((d ^ p ^ s) << 24);
      u[1152 + i] = v; u[1408 + i] = rot(v, 8);
      u[1664 + i] = rot(v, 16); u[1920 + i] = rot(v, 24);
    }
  }

  function key(nk) {
    var i, x, rc = 1, nr = nk + 6, r, j;
    for (i = nk; i < 4 * (nk + 7); i++) {
      x = u[EK + i - 1];
      if (i % nk === 0) { x = sub(rot(x, 24)) ^ rc; rc = xt(rc); }
      else if (nk === 8 && i % nk === 4) x = sub(x);
      u[EK + i] = u[EK + i - nk] ^ x;
    }
    for (r = 0; r <= nr; r++) {
      for (j = 0; j < 4; j++) {
        x = u[EK + 4 * (nr - r) + j];
        if (r && r !== nr) x = u[1152 + b[x & 255]] ^ u[1408 + b[(x >>> 8) & 255]] ^
          u[1664 + b[(x >>> 16) & 255]] ^ u[1920 + b[x >>> 24]];
        u[DK + 4 * r + j] = x;
      }
    }
  }

  function hashKey() {
    var h0 = swap(u[H]), h1 = swap(u[H + 1]), h2 = swap(u[H + 2]), h3 = swap(u[H + 3]);
    var w, t, bit, j, k, v, carry;
    for (w = 0; w < 16; w++) {
      t = GH + w * 1024;
      u[t] = u[t + 1] = u[t + 2] = u[t + 3] = 0;
      for (bit = 128; bit; bit >>>= 1) {
        k = t + 4 * bit;
        u[k] = swap(h0); u[k + 1] = swap(h1); u[k + 2] = swap(h2); u[k + 3] = swap(h3);
        carry = h3 & 1;
        h3 = (h3 >>> 1) | (h2 << 31); h2 = (h2 >>> 1) | (h1 << 31);
        h1 = (h1 >>> 1) | (h0 << 31); h0 = (h0 >>> 1) ^ (-carry & 0xe1000000);
        for (j = 2 * bit; j < 256; j += 2 * bit) {
          v = t + 4 * j;
          u[v + 4 * bit] = u[v] ^ u[k]; u[v + 4 * bit + 1] = u[v + 1] ^ u[k + 1];
          u[v + 4 * bit + 2] = u[v + 2] ^ u[k + 2]; u[v + 4 * bit + 3] = u[v + 3] ^ u[k + 3];
        }
      }
    }
  }

  function hash(p, n) {
    var h0 = u[HS], h1 = u[HS + 1], h2 = u[HS + 2], h3 = u[HS + 3];
    var pos, j, k, a, c, d, e, x, at;
    for (pos = 0; pos < n; pos += 16) {
      at = (p + pos) >>> 2;
      if (n - pos >= 16) { h0 ^= u[at]; h1 ^= u[at + 1]; h2 ^= u[at + 2]; h3 ^= u[at + 3]; }
      else {
        for (j = 0; j < n - pos; j++) {
          x = b[p + pos + j] << (8 * (j & 3));
          if (j < 4) h0 ^= x; else if (j < 8) h1 ^= x; else if (j < 12) h2 ^= x; else h3 ^= x;
        }
      }
      a = c = d = e = 0;
      for (j = 0; j < 16; j++) {
        x = j < 4 ? h0 : j < 8 ? h1 : j < 12 ? h2 : h3;
        k = GH + 1024 * j + 4 * ((x >>> (8 * (j & 3))) & 255);
        a ^= u[k]; c ^= u[k + 1]; d ^= u[k + 2]; e ^= u[k + 3];
      }
      h0 = a; h1 = c; h2 = d; h3 = e;
    }
    u[HS] = h0; u[HS + 1] = h1; u[HS + 2] = h2; u[HS + 3] = h3;
  }
  var intCore = integerCore({ Uint8Array: Uint8Array, Uint32Array: Uint32Array }, {}, buffer);
  return { t: tables, k: key, r: intCore.r, d: intCore.d, h: hashKey, u: hash };
};

// Explicit integer coercions and byte offsets are part of the asm.js contract.
// This is handwritten JavaScript and also runs as ordinary ES5 when asm.js is
// unavailable. Keep the function intact through bundling: optimizers that drop
// its directive can disable integer compilation. The heap is fixed at setup.
// ABI: S=0, inverse S=256, TE=512, TD=4608, EK=8704, DK=8944, IV=9184.
function integerCore(stdlib, foreign, buffer) {
  "use asm";
  var B = new stdlib.Uint8Array(buffer), U = new stdlib.Uint32Array(buffer);
  function run(p, n, nr, mode, bits) {
    p = p | 0;
    n = n | 0;
    nr = nr | 0;
    mode = mode | 0;
    bits = bits | 0;
    var a = 0, c = 0, d = 0, e = 0, x = 0, y = 0, z = 0, w = 0, r = 0, at = 0, end = 0, stop = 0, i = 0, rem = 0, mask = 0, v = 0, prev0 = 0, prev1 = 0, prev2 = 0, prev3 = 0;
    end = p + n | 0;
    stop = nr << 2;
    prev0 = U[2296] | 0;
    prev1 = U[2297] | 0;
    prev2 = U[2298] | 0;
    prev3 = U[2299] | 0;
    for (at = p; (at | 0) < (end | 0); at = at + 16 | 0) {
      a = U[at >> 2] | 0;
      c = U[at + 4 >> 2] | 0;
      d = U[at + 8 >> 2] | 0;
      e = U[at + 12 >> 2] | 0;
      if ((mode | 0) == 1) {
        a = U[2296] | 0;
        c = U[2297] | 0;
        d = U[2298] | 0;
        e = U[2299] | 0;
      } else if ((mode & 2) != 0) {
        a = a ^ prev0;
        c = c ^ prev1;
        d = d ^ prev2;
        e = e ^ prev3;
      }
      a = a ^ (U[2176] | 0);
      c = c ^ (U[2177] | 0);
      d = d ^ (U[2178] | 0);
      e = e ^ (U[2179] | 0);
      for (r = 4; (r | 0) < (stop | 0); r = r + 4 | 0) {
        x = (U[512 + (a >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[1536 + (c >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[2560 + (d >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[3584 + (e >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8704 + (r << 2) >> 2] | 0);
        y = (U[512 + (c >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[1536 + (d >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[2560 + (e >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[3584 + (a >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8708 + (r << 2) >> 2] | 0);
        z = (U[512 + (d >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[1536 + (e >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[2560 + (a >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[3584 + (c >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8712 + (r << 2) >> 2] | 0);
        w = (U[512 + (e >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[1536 + (a >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[2560 + (c >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[3584 + (d >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8716 + (r << 2) >> 2] | 0);
        a = x;
        c = y;
        d = z;
        e = w;
      }
      x = ((B[0 + (a >>> 0 & 255) | 0] | 0) << 0 | (B[0 + (c >>> 8 & 255) | 0] | 0) << 8 | (B[0 + (d >>> 16 & 255) | 0] | 0) << 16 | (B[0 + (e >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8704 + (r << 2) >> 2] | 0);
      y = ((B[0 + (c >>> 0 & 255) | 0] | 0) << 0 | (B[0 + (d >>> 8 & 255) | 0] | 0) << 8 | (B[0 + (e >>> 16 & 255) | 0] | 0) << 16 | (B[0 + (a >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8708 + (r << 2) >> 2] | 0);
      z = ((B[0 + (d >>> 0 & 255) | 0] | 0) << 0 | (B[0 + (e >>> 8 & 255) | 0] | 0) << 8 | (B[0 + (a >>> 16 & 255) | 0] | 0) << 16 | (B[0 + (c >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8712 + (r << 2) >> 2] | 0);
      w = ((B[0 + (e >>> 0 & 255) | 0] | 0) << 0 | (B[0 + (a >>> 8 & 255) | 0] | 0) << 8 | (B[0 + (c >>> 16 & 255) | 0] | 0) << 16 | (B[0 + (d >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8716 + (r << 2) >> 2] | 0);
      if ((mode | 0) == 1) {
        if ((end - at | 0) < 16) {
          for (i = 0; (i | 0) < (end - at | 0); i = i + 1 | 0) {
            v = w;
            if ((i | 0) < 4) v = x; else if ((i | 0) < 8) v = y; else if ((i | 0) < 12) v = z;
            B[at + i | 0] = (B[at + i | 0] | 0) ^ v >>> ((i & 3) << 3);
          }
          return;
        }
        x = x ^ (U[at >> 2] | 0);
        y = y ^ (U[at + 4 >> 2] | 0);
        z = z ^ (U[at + 8 >> 2] | 0);
        w = w ^ (U[at + 12 >> 2] | 0);
        rem = bits;
        for (i = 9199; (rem | 0) > 0; i = i - 1 | 0) {
          mask = 255;
          if ((rem | 0) < 8) mask = (1 << rem) - 1 | 0;
          v = (B[i] | 0) + 1 & mask;
          B[i] = (B[i] | 0) & ~mask | v;
          if (v | 0) break;
          rem = rem - 8 | 0;
        }
      } else {
        prev0 = x;
        prev1 = y;
        prev2 = z;
        prev3 = w;
      }
      if ((mode | 0) != 3) {
        U[at >> 2] = x;
        U[at + 4 >> 2] = y;
        U[at + 8 >> 2] = z;
        U[at + 12 >> 2] = w;
      }
    }
    if ((mode | 0) == 3) {
      U[2296] = prev0; U[2297] = prev1; U[2298] = prev2; U[2299] = prev3;
    }
  }
  function inverse(p, n, nr) {
    p = p | 0;
    n = n | 0;
    nr = nr | 0;
    var a = 0, c = 0, d = 0, e = 0, x = 0, y = 0, z = 0, w = 0, r = 0, at = 0, end = 0, stop = 0, prev0 = 0, prev1 = 0, prev2 = 0, prev3 = 0, i0 = 0, i1 = 0, i2 = 0, i3 = 0;
    end = p + n | 0;
    stop = nr << 2;
    prev0 = U[2296] | 0;
    prev1 = U[2297] | 0;
    prev2 = U[2298] | 0;
    prev3 = U[2299] | 0;
    for (at = p; (at | 0) < (end | 0); at = at + 16 | 0) {
      a = U[at >> 2] | 0;
      c = U[at + 4 >> 2] | 0;
      d = U[at + 8 >> 2] | 0;
      e = U[at + 12 >> 2] | 0;
      i0 = a;
      i1 = c;
      i2 = d;
      i3 = e;
      a = a ^ (U[2236] | 0);
      c = c ^ (U[2237] | 0);
      d = d ^ (U[2238] | 0);
      e = e ^ (U[2239] | 0);
      for (r = 4; (r | 0) < (stop | 0); r = r + 4 | 0) {
        x = (U[4608 + (a >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[5632 + (e >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[6656 + (d >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[7680 + (c >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8944 + (r << 2) >> 2] | 0);
        y = (U[4608 + (c >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[5632 + (a >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[6656 + (e >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[7680 + (d >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8948 + (r << 2) >> 2] | 0);
        z = (U[4608 + (d >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[5632 + (c >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[6656 + (a >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[7680 + (e >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8952 + (r << 2) >> 2] | 0);
        w = (U[4608 + (e >>> 0 & 255) * 4 >> 2] | 0)
        ^ (U[5632 + (d >>> 8 & 255) * 4 >> 2] | 0)
        ^ (U[6656 + (c >>> 16 & 255) * 4 >> 2] | 0)
        ^ (U[7680 + (a >>> 24 & 255) * 4 >> 2] | 0)
        ^ (U[8956 + (r << 2) >> 2] | 0);
        a = x;
        c = y;
        d = z;
        e = w;
      }
      x = ((B[256 + (a >>> 0 & 255) | 0] | 0) << 0 | (B[256 + (e >>> 8 & 255) | 0] | 0) << 8 | (B[256 + (d >>> 16 & 255) | 0] | 0) << 16 | (B[256 + (c >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8944 + (r << 2) >> 2] | 0);
      y = ((B[256 + (c >>> 0 & 255) | 0] | 0) << 0 | (B[256 + (a >>> 8 & 255) | 0] | 0) << 8 | (B[256 + (e >>> 16 & 255) | 0] | 0) << 16 | (B[256 + (d >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8948 + (r << 2) >> 2] | 0);
      z = ((B[256 + (d >>> 0 & 255) | 0] | 0) << 0 | (B[256 + (c >>> 8 & 255) | 0] | 0) << 8 | (B[256 + (a >>> 16 & 255) | 0] | 0) << 16 | (B[256 + (e >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8952 + (r << 2) >> 2] | 0);
      w = ((B[256 + (e >>> 0 & 255) | 0] | 0) << 0 | (B[256 + (d >>> 8 & 255) | 0] | 0) << 8 | (B[256 + (c >>> 16 & 255) | 0] | 0) << 16 | (B[256 + (a >>> 24 & 255) | 0] | 0) << 24)
        ^ (U[8956 + (r << 2) >> 2] | 0);
      x = x ^ prev0;
      y = y ^ prev1;
      z = z ^ prev2;
      w = w ^ prev3;
      prev0 = i0;
      prev1 = i1;
      prev2 = i2;
      prev3 = i3;
      U[at >> 2] = x;
      U[at + 4 >> 2] = y;
      U[at + 8 >> 2] = z;
      U[at + 12 >> 2] = w;
    }
  }
  return {
    r: run,
    d: inverse
  };
}
