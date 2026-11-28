'use strict';

// Handwritten ES5. State matches the Wasm ABI; larger paired tables follow it.
// Payload starts after these extra tables. No C-to-JS translation.
// Table rounds follow the Rijndael specification. See NOTICE for reference credits.
/** @internal Create the scalar JavaScript backend over an existing fixed buffer. */
module.exports = function jsCore(buffer) {
  var b = new Uint8Array(buffer), u = new Uint32Array(buffer);
  var EK = 2176, DK = 2236, IV = 2296, HS = 2300, H = 2304, GH = 2320;
  var TE01 = 18704, TE23 = 84240, TD01 = 149776, TD23 = 215312;
  var s2 = new Uint16Array(buffer, 1123392, 65536), is2 = new Uint16Array(buffer, 1254464, 65536);
  var ek = new Uint32Array(buffer, 8704, 60), dk = new Uint32Array(buffer, 8944, 60);

  function xt(x) { return (x << 1) ^ ((x >>> 7) * 283); }
  function rot(x, n) { return (x << n) | (x >>> (32 - n)); }
  function swap(x) { return (x << 24) | ((x << 8) & 16711680) | ((x >>> 8) & 65280) | (x >>> 24); }
  function sub(x) { return s2[x & 65535] | (s2[x >>> 16] << 16); }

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
      s2[i] = b[i & 255] | (b[i >>> 8] << 8);
      is2[i] = b[256 + (i & 255)] | (b[256 + (i >>> 8)] << 8);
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
    if (mode === 2) { cbc(p, n, nr); return; }
    var end = p + n, pos, i, r, a, c, d, e, x, y, z, w, at;
    var rem, mask, v;
    for (pos = p; pos < end; pos += 16) {
      at = pos >>> 2;
      if (mode === 1) { a = u[IV]; c = u[IV + 1]; d = u[IV + 2]; e = u[IV + 3]; }
      else {
        a = u[at]; c = u[at + 1]; d = u[at + 2]; e = u[at + 3];
      }
      a ^= ek[0]; c ^= ek[1]; d ^= ek[2]; e ^= ek[3];
      x = u[TE01 + ((a & 255) | (c & 65280))] ^ u[TE23 + (((d >>> 16) & 255) | ((e >>> 16) & 65280))] ^ ek[4];
      y = u[TE01 + ((c & 255) | (d & 65280))] ^ u[TE23 + (((e >>> 16) & 255) | ((a >>> 16) & 65280))] ^ ek[5];
      z = u[TE01 + ((d & 255) | (e & 65280))] ^ u[TE23 + (((a >>> 16) & 255) | ((c >>> 16) & 65280))] ^ ek[6];
      w = u[TE01 + ((e & 255) | (a & 65280))] ^ u[TE23 + (((c >>> 16) & 255) | ((d >>> 16) & 65280))] ^ ek[7];
      a = x; c = y; d = z; e = w;
      for (r = 8; r < 4 * nr; r += 8) {
        x = u[TE01 + ((a & 255) | (c & 65280))] ^ u[TE23 + (((d >>> 16) & 255) | ((e >>> 16) & 65280))] ^ ek[r];
        y = u[TE01 + ((c & 255) | (d & 65280))] ^ u[TE23 + (((e >>> 16) & 255) | ((a >>> 16) & 65280))] ^ ek[r + 1];
        z = u[TE01 + ((d & 255) | (e & 65280))] ^ u[TE23 + (((a >>> 16) & 255) | ((c >>> 16) & 65280))] ^ ek[r + 2];
        w = u[TE01 + ((e & 255) | (a & 65280))] ^ u[TE23 + (((c >>> 16) & 255) | ((d >>> 16) & 65280))] ^ ek[r + 3];
        a = u[TE01 + ((x & 255) | (y & 65280))] ^ u[TE23 + (((z >>> 16) & 255) | ((w >>> 16) & 65280))] ^ ek[r + 4];
        c = u[TE01 + ((y & 255) | (z & 65280))] ^ u[TE23 + (((w >>> 16) & 255) | ((x >>> 16) & 65280))] ^ ek[r + 5];
        d = u[TE01 + ((z & 255) | (w & 65280))] ^ u[TE23 + (((x >>> 16) & 255) | ((y >>> 16) & 65280))] ^ ek[r + 6];
        e = u[TE01 + ((w & 255) | (x & 65280))] ^ u[TE23 + (((y >>> 16) & 255) | ((z >>> 16) & 65280))] ^ ek[r + 7];
      }
      x = (s2[(a & 255) | (c & 65280)] | (s2[((d >>> 16) & 255) | ((e >>> 16) & 65280)] << 16)) ^ ek[r];
      y = (s2[(c & 255) | (d & 65280)] | (s2[((e >>> 16) & 255) | ((a >>> 16) & 65280)] << 16)) ^ ek[r + 1];
      z = (s2[(d & 255) | (e & 65280)] | (s2[((a >>> 16) & 255) | ((c >>> 16) & 65280)] << 16)) ^ ek[r + 2];
      w = (s2[(e & 255) | (a & 65280)] | (s2[((c >>> 16) & 255) | ((d >>> 16) & 65280)] << 16)) ^ ek[r + 3];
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
      }
      u[at] = x; u[at + 1] = y; u[at + 2] = z; u[at + 3] = w;
    }
  }

  // CBC's dependency chain benefits from its own small loop without CTR state.
  function cbc(p, n, nr) {
    var at = p >>> 2, end = (p + n) >>> 2, r, stop = nr * 4;
    var a = u[IV], c = u[IV + 1], d = u[IV + 2], e = u[IV + 3], x, y, z, w;
    for (; at < end; at += 4) {
      a ^= u[at] ^ ek[0]; c ^= u[at + 1] ^ ek[1]; d ^= u[at + 2] ^ ek[2]; e ^= u[at + 3] ^ ek[3];
      x = u[128 + (a & 255)] ^ u[384 + ((c >>> 8) & 255)] ^ u[640 + ((d >>> 16) & 255)] ^ u[896 + (e >>> 24)] ^ ek[4];
      y = u[128 + (c & 255)] ^ u[384 + ((d >>> 8) & 255)] ^ u[640 + ((e >>> 16) & 255)] ^ u[896 + (a >>> 24)] ^ ek[5];
      z = u[128 + (d & 255)] ^ u[384 + ((e >>> 8) & 255)] ^ u[640 + ((a >>> 16) & 255)] ^ u[896 + (c >>> 24)] ^ ek[6];
      w = u[128 + (e & 255)] ^ u[384 + ((a >>> 8) & 255)] ^ u[640 + ((c >>> 16) & 255)] ^ u[896 + (d >>> 24)] ^ ek[7];
      a = x; c = y; d = z; e = w;
      for (r = 8; r < stop; r += 8) {
        x = u[128 + (a & 255)] ^ u[384 + ((c >>> 8) & 255)] ^ u[640 + ((d >>> 16) & 255)] ^ u[896 + (e >>> 24)] ^ ek[r];
        y = u[128 + (c & 255)] ^ u[384 + ((d >>> 8) & 255)] ^ u[640 + ((e >>> 16) & 255)] ^ u[896 + (a >>> 24)] ^ ek[r + 1];
        z = u[128 + (d & 255)] ^ u[384 + ((e >>> 8) & 255)] ^ u[640 + ((a >>> 16) & 255)] ^ u[896 + (c >>> 24)] ^ ek[r + 2];
        w = u[128 + (e & 255)] ^ u[384 + ((a >>> 8) & 255)] ^ u[640 + ((c >>> 16) & 255)] ^ u[896 + (d >>> 24)] ^ ek[r + 3];
        a = u[128 + (x & 255)] ^ u[384 + ((y >>> 8) & 255)] ^ u[640 + ((z >>> 16) & 255)] ^ u[896 + (w >>> 24)] ^ ek[r + 4];
        c = u[128 + (y & 255)] ^ u[384 + ((z >>> 8) & 255)] ^ u[640 + ((w >>> 16) & 255)] ^ u[896 + (x >>> 24)] ^ ek[r + 5];
        d = u[128 + (z & 255)] ^ u[384 + ((w >>> 8) & 255)] ^ u[640 + ((x >>> 16) & 255)] ^ u[896 + (y >>> 24)] ^ ek[r + 6];
        e = u[128 + (w & 255)] ^ u[384 + ((x >>> 8) & 255)] ^ u[640 + ((y >>> 16) & 255)] ^ u[896 + (z >>> 24)] ^ ek[r + 7];
      }
      x = (s2[(a & 255) | (c & 65280)] | (s2[((d >>> 16) & 255) | ((e >>> 16) & 65280)] << 16)) ^ ek[r];
      y = (s2[(c & 255) | (d & 65280)] | (s2[((e >>> 16) & 255) | ((a >>> 16) & 65280)] << 16)) ^ ek[r + 1];
      z = (s2[(d & 255) | (e & 65280)] | (s2[((a >>> 16) & 255) | ((c >>> 16) & 65280)] << 16)) ^ ek[r + 2];
      w = (s2[(e & 255) | (a & 65280)] | (s2[((c >>> 16) & 255) | ((d >>> 16) & 65280)] << 16)) ^ ek[r + 3];
      u[at] = a = x; u[at + 1] = c = y; u[at + 2] = d = z; u[at + 3] = e = w;
    }
  }

  function inverse(p, n, nr) {
    var pos, at, r, a, c, d, e, x, y, z, w, i0, i1, i2, i3;
    var c0 = u[IV], c1 = u[IV + 1], c2 = u[IV + 2], c3 = u[IV + 3];
    for (pos = p; pos < p + n; pos += 16) {
      at = pos >>> 2;
      i0 = u[at]; i1 = u[at + 1]; i2 = u[at + 2]; i3 = u[at + 3];
      a = i0 ^ dk[0]; c = i1 ^ dk[1]; d = i2 ^ dk[2]; e = i3 ^ dk[3];
      x = u[TD01 + ((a & 255) | (e & 65280))] ^ u[TD23 + (((d >>> 16) & 255) | ((c >>> 16) & 65280))] ^ dk[4];
      y = u[TD01 + ((c & 255) | (a & 65280))] ^ u[TD23 + (((e >>> 16) & 255) | ((d >>> 16) & 65280))] ^ dk[5];
      z = u[TD01 + ((d & 255) | (c & 65280))] ^ u[TD23 + (((a >>> 16) & 255) | ((e >>> 16) & 65280))] ^ dk[6];
      w = u[TD01 + ((e & 255) | (d & 65280))] ^ u[TD23 + (((c >>> 16) & 255) | ((a >>> 16) & 65280))] ^ dk[7];
      a = x; c = y; d = z; e = w;
      for (r = 8; r < 4 * nr; r += 8) {
        x = u[TD01 + ((a & 255) | (e & 65280))] ^ u[TD23 + (((d >>> 16) & 255) | ((c >>> 16) & 65280))] ^ dk[r];
        y = u[TD01 + ((c & 255) | (a & 65280))] ^ u[TD23 + (((e >>> 16) & 255) | ((d >>> 16) & 65280))] ^ dk[r + 1];
        z = u[TD01 + ((d & 255) | (c & 65280))] ^ u[TD23 + (((a >>> 16) & 255) | ((e >>> 16) & 65280))] ^ dk[r + 2];
        w = u[TD01 + ((e & 255) | (d & 65280))] ^ u[TD23 + (((c >>> 16) & 255) | ((a >>> 16) & 65280))] ^ dk[r + 3];
        a = u[TD01 + ((x & 255) | (w & 65280))] ^ u[TD23 + (((z >>> 16) & 255) | ((y >>> 16) & 65280))] ^ dk[r + 4];
        c = u[TD01 + ((y & 255) | (x & 65280))] ^ u[TD23 + (((w >>> 16) & 255) | ((z >>> 16) & 65280))] ^ dk[r + 5];
        d = u[TD01 + ((z & 255) | (y & 65280))] ^ u[TD23 + (((x >>> 16) & 255) | ((w >>> 16) & 65280))] ^ dk[r + 6];
        e = u[TD01 + ((w & 255) | (z & 65280))] ^ u[TD23 + (((y >>> 16) & 255) | ((x >>> 16) & 65280))] ^ dk[r + 7];
      }
      u[at] = (is2[(a & 255) | (e & 65280)] | (is2[((d >>> 16) & 255) | ((c >>> 16) & 65280)] << 16)) ^ dk[r] ^ c0;
      u[at + 1] = (is2[(c & 255) | (a & 65280)] | (is2[((e >>> 16) & 255) | ((d >>> 16) & 65280)] << 16)) ^ dk[r + 1] ^ c1;
      u[at + 2] = (is2[(d & 255) | (c & 65280)] | (is2[((a >>> 16) & 255) | ((e >>> 16) & 65280)] << 16)) ^ dk[r + 2] ^ c2;
      u[at + 3] = (is2[(e & 255) | (d & 65280)] | (is2[((c >>> 16) & 255) | ((a >>> 16) & 65280)] << 16)) ^ dk[r + 3] ^ c3;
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
