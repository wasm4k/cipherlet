'use strict';

// Handwritten ES5. The layout matches the Wasm ABI; no C-to-JS translation.
// Table rounds follow the Rijndael specification. See NOTICE for reference credits.
/** @internal Create the scalar JavaScript backend over an existing fixed buffer. */
module.exports = function jsCore(buffer) {
  var b = new Uint8Array(buffer), u = new Uint32Array(buffer);
  var EK = 2176, DK = 2236, IV = 2296, HS = 2300, H = 2304, GH = 2320;
  var TE01 = 18704, TE23 = 84240, TD01 = 149776, TD23 = 215312;
  var e01 = new Uint32Array(buffer, TE01 * 4, 65536), e23 = new Uint32Array(buffer, TE23 * 4, 65536);
  var d01 = new Uint32Array(buffer, TD01 * 4, 65536), d23 = new Uint32Array(buffer, TD23 * 4, 65536);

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
    for (i = 0; i < 65536; i++) {
      u[TE01 + i] = u[128 + (i & 255)] ^ u[384 + (i >>> 8)];
      u[TE23 + i] = u[640 + (i & 255)] ^ u[896 + (i >>> 8)];
      u[TD01 + i] = u[1152 + (i & 255)] ^ u[1408 + (i >>> 8)];
      u[TD23 + i] = u[1664 + (i & 255)] ^ u[1920 + (i >>> 8)];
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

  function run(p, n, nr, mode, bits) {
    var end = p + n, pos, i, r, a, c, d, e, x, y, z, w, at;
    var c0 = u[IV], c1 = u[IV + 1], c2 = u[IV + 2], c3 = u[IV + 3];
    var rem, mask, v;
    for (pos = p; pos < end; pos += 16) {
      at = pos >>> 2;
      if (mode === 1) { a = u[IV]; c = u[IV + 1]; d = u[IV + 2]; e = u[IV + 3]; }
      else {
        a = u[at]; c = u[at + 1]; d = u[at + 2]; e = u[at + 3];
        if (mode === 2) { a ^= c0; c ^= c1; d ^= c2; e ^= c3; }
      }
      a ^= u[EK]; c ^= u[EK + 1]; d ^= u[EK + 2]; e ^= u[EK + 3];
      for (r = EK + 4; r < EK + 4 * nr; r += 4) {
        x = e01[(a & 255) | (c & 65280)] ^ e23[((d >>> 16) & 255) | ((e >>> 16) & 65280)] ^ u[r];
        y = e01[(c & 255) | (d & 65280)] ^ e23[((e >>> 16) & 255) | ((a >>> 16) & 65280)] ^ u[r + 1];
        z = e01[(d & 255) | (e & 65280)] ^ e23[((a >>> 16) & 255) | ((c >>> 16) & 65280)] ^ u[r + 2];
        w = e01[(e & 255) | (a & 65280)] ^ e23[((c >>> 16) & 255) | ((d >>> 16) & 65280)] ^ u[r + 3];
        a = x; c = y; d = z; e = w;
      }
      x = (b[a & 255] | (b[(c >>> 8) & 255] << 8) | (b[(d >>> 16) & 255] << 16) | (b[e >>> 24] << 24)) ^ u[r];
      y = (b[c & 255] | (b[(d >>> 8) & 255] << 8) | (b[(e >>> 16) & 255] << 16) | (b[a >>> 24] << 24)) ^ u[r + 1];
      z = (b[d & 255] | (b[(e >>> 8) & 255] << 8) | (b[(a >>> 16) & 255] << 16) | (b[c >>> 24] << 24)) ^ u[r + 2];
      w = (b[e & 255] | (b[(a >>> 8) & 255] << 8) | (b[(c >>> 16) & 255] << 16) | (b[d >>> 24] << 24)) ^ u[r + 3];
      if (mode === 1) {
        if (end - pos < 16) {
          for (i = 0; i < end - pos; i++) b[pos + i] ^= (i < 4 ? x : i < 8 ? y : i < 12 ? z : w) >>> (8 * (i & 3));
          break;
        }
        x ^= u[at]; y ^= u[at + 1]; z ^= u[at + 2]; w ^= u[at + 3];
        rem = bits;
        for (i = 9199; rem > 0; i--, rem -= 8) {
          mask = rem < 8 ? (1 << rem) - 1 : 255;
          v = (b[i] + 1) & mask;
          b[i] = (b[i] & ~mask) | v;
          if (v) break;
        }
      } else { c0 = x; c1 = y; c2 = z; c3 = w; }
      u[at] = x; u[at + 1] = y; u[at + 2] = z; u[at + 3] = w;
    }
  }

  function inverse(p, n, nr) {
    var pos, at, r, a, c, d, e, x, y, z, w, i0, i1, i2, i3;
    var c0 = u[IV], c1 = u[IV + 1], c2 = u[IV + 2], c3 = u[IV + 3];
    for (pos = p; pos < p + n; pos += 16) {
      at = pos >>> 2;
      i0 = u[at]; i1 = u[at + 1]; i2 = u[at + 2]; i3 = u[at + 3];
      a = i0 ^ u[DK]; c = i1 ^ u[DK + 1]; d = i2 ^ u[DK + 2]; e = i3 ^ u[DK + 3];
      for (r = DK + 4; r < DK + 4 * nr; r += 4) {
        x = d01[(a & 255) | (e & 65280)] ^ d23[((d >>> 16) & 255) | ((c >>> 16) & 65280)] ^ u[r];
        y = d01[(c & 255) | (a & 65280)] ^ d23[((e >>> 16) & 255) | ((d >>> 16) & 65280)] ^ u[r + 1];
        z = d01[(d & 255) | (c & 65280)] ^ d23[((a >>> 16) & 255) | ((e >>> 16) & 65280)] ^ u[r + 2];
        w = d01[(e & 255) | (d & 65280)] ^ d23[((c >>> 16) & 255) | ((a >>> 16) & 65280)] ^ u[r + 3];
        a = x; c = y; d = z; e = w;
      }
      u[at] = (b[256 + (a & 255)] | (b[256 + ((e >>> 8) & 255)] << 8) | (b[256 + ((d >>> 16) & 255)] << 16) | (b[256 + (c >>> 24)] << 24)) ^ u[r] ^ c0;
      u[at + 1] = (b[256 + (c & 255)] | (b[256 + ((a >>> 8) & 255)] << 8) | (b[256 + ((e >>> 16) & 255)] << 16) | (b[256 + (d >>> 24)] << 24)) ^ u[r + 1] ^ c1;
      u[at + 2] = (b[256 + (d & 255)] | (b[256 + ((c >>> 8) & 255)] << 8) | (b[256 + ((a >>> 16) & 255)] << 16) | (b[256 + (e >>> 24)] << 24)) ^ u[r + 2] ^ c2;
      u[at + 3] = (b[256 + (e & 255)] | (b[256 + ((d >>> 8) & 255)] << 8) | (b[256 + ((c >>> 16) & 255)] << 16) | (b[256 + (a >>> 24)] << 24)) ^ u[r + 3] ^ c3;
      c0 = i0; c1 = i1; c2 = i2; c3 = i3;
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
  return { t: tables, k: key, r: run, d: inverse, h: hashKey, u: hash };
};
