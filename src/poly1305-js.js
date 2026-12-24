'use strict';

// Poly1305 for both ChaCha and secretbox. Each group of six 22-bit limbs
// spans 132 bits. Since 2^130 = 5 mod p, carries past limb five wrap at 20.
// Keep the same limbs in the fixed page between short and long updates.
module.exports = function (w) {
  function key() {
    var t0 = w[16] & 0x0fffffff, t1 = w[17] & 0x0ffffffc;
    var t2 = w[18] & 0x0ffffffc, t3 = w[19] & 0x0ffffffc;
    // Keep the pad in words 20..23 and discard unused bytes of block zero.
    w[16] = w[17] = w[18] = w[19] = 0;
    w[30] = w[31] = 0;
    w[24] = t0 & 4194303;
    w[25] = ((t0 >>> 22) | (t1 << 10)) & 4194303;
    w[26] = ((t1 >>> 12) | (t2 << 20)) & 4194303;
    w[27] = (t2 >>> 2) & 4194303;
    w[28] = ((t2 >>> 24) | (t3 << 8)) & 4194303;
    w[29] = t3 >>> 14;
    for (var i = 34; i < 40; i++) w[i] = 0;
  }

  // Combine two complete blocks per reduction for long windows. Computing
  // q = r^2 once per window avoids keeping a second key in the context.
  function updatePairs(p, n) {
    var mask = 4194303, inverse = 1 / 4194304;
    var t0, t1, t2, t3;
    var r0 = w[24], r1 = w[25], r2 = w[26];
    var r3 = w[27], r4 = w[28], r5 = w[29];
    // Symmetric cross terms leave 21 distinct products in the square.
    var q0 = r0 * r0 + 20 * (r3 * r3 + 2 * (r1 * r5 + r2 * r4));
    var q1 = 2 * r0 * r1 + 40 * (r2 * r5 + r3 * r4);
    var q2 = r1 * r1 + 2 * r0 * r2 + 20 * (r4 * r4 + 2 * r3 * r5);
    var q3 = 2 * (r0 * r3 + r1 * r2) + 40 * r4 * r5;
    var q4 = r2 * r2 + 2 * (r0 * r4 + r1 * r3) + 20 * r5 * r5;
    var q5 = 2 * (r0 * r5 + r1 * r4 + r2 * r3);
    q1 += (q0 * inverse) | 0;
    q2 += (q1 * inverse) | 0;
    q3 += (q2 * inverse) | 0;
    q4 += (q3 * inverse) | 0;
    q5 += (q4 * inverse) | 0;
    q0 = (q0 & mask) + 20 * ((q5 * inverse) | 0);
    q1 = (q1 & mask) + (q0 >>> 22);
    q0 &= mask;
    q2 &= mask;
    q3 &= mask;
    q4 &= mask;
    q5 &= mask;

    // Split each operand at 66 bits. For x = 2^66 we have x^2 = 20 mod p.
    // The product (a+bx)(r+sx) shares (a+b)r between its two coefficients.
    // Add b(20s-r) to the low coefficient and a(s-r) to the high one.
    var rLow0 = 20 * r3 - r0, rLow1 = 20 * r4 - r1, rLow2 = 20 * r5 - r2;
    var qLow0 = 20 * q3 - q0, qLow1 = 20 * q4 - q1, qLow2 = 20 * q5 - q2;
    var rHigh0 = r3 - r0, rHigh1 = r4 - r1, rHigh2 = r5 - r2;
    var qHigh0 = q3 - q0, qHigh1 = q4 - q1, qHigh2 = q5 - q2;

    var h0 = w[34], h1 = w[35], h2 = w[36];
    var h3 = w[37], h4 = w[38], h5 = w[39];
    var i, end = (p + n) >>> 2;
    var a0, a1, a2, a3, a4, a5, b0, b1, b2, b3, b4, b5;
    var sumA0, sumA1, sumA2, sumB0, sumB1, sumB2, shared, wrap;
    var d0, d1, d2, d3, d4, d5, u0, u1, u2, u3, u4, u5;

    for (i = p >>> 2; i < end; i += 8) {
      t0 = w[i]; t1 = w[i + 1]; t2 = w[i + 2]; t3 = w[i + 3];
      a0 = h0 + (t0 & mask);
      a1 = h1 + (((t0 >>> 22) | (t1 << 10)) & mask);
      a2 = h2 + (((t1 >>> 12) | (t2 << 20)) & mask);
      a3 = h3 + ((t2 >>> 2) & mask);
      a4 = h4 + (((t2 >>> 24) | (t3 << 8)) & mask);
      a5 = h5 + ((t3 >>> 14) | 262144);

      t0 = w[i + 4]; t1 = w[i + 5]; t2 = w[i + 6]; t3 = w[i + 7];
      b0 = t0 & mask;
      b1 = ((t0 >>> 22) | (t1 << 10)) & mask;
      b2 = ((t1 >>> 12) | (t2 << 20)) & mask;
      b3 = (t2 >>> 2) & mask;
      b4 = ((t2 >>> 24) | (t3 << 8)) & mask;
      b5 = (t3 >>> 14) | 262144;

      // Two successive updates are (h + block0) * q + block1 * r.
      // Each product uses nine groups of three multiplies. Contributions
      // crossing the 66-bit split exchange their low and high coefficients
      // and multiply the old high coefficient by 20.
      sumA0 = a0 + a3; sumA1 = a1 + a4; sumA2 = a2 + a5;
      sumB0 = b0 + b3; sumB1 = b1 + b4; sumB2 = b2 + b5;
      shared = sumA0 * q0 + sumB0 * r0;
      wrap = sumA1 * q2 + sumA2 * q1 + sumB1 * r2 + sumB2 * r1;
      d0 = shared + a3 * qLow0 + b3 * rLow0
         + 20 * (wrap + a1 * qHigh2 + a2 * qHigh1 + b1 * rHigh2 + b2 * rHigh1);
      d3 = shared + a0 * qHigh0 + b0 * rHigh0
         + wrap + a4 * qLow2 + a5 * qLow1 + b4 * rLow2 + b5 * rLow1;

      shared = sumA0 * q1 + sumA1 * q0 + sumB0 * r1 + sumB1 * r0;
      wrap = sumA2 * q2 + sumB2 * r2;
      d1 = shared + a3 * qLow1 + a4 * qLow0 + b3 * rLow1 + b4 * rLow0
         + 20 * (wrap + a2 * qHigh2 + b2 * rHigh2);
      d4 = shared + a0 * qHigh1 + a1 * qHigh0 + b0 * rHigh1 + b1 * rHigh0
         + wrap + a5 * qLow2 + b5 * rLow2;

      shared = sumA0 * q2 + sumA1 * q1 + sumA2 * q0 + sumB0 * r2 + sumB1 * r1 + sumB2 * r0;
      d2 = shared + a3 * qLow2 + a4 * qLow1 + a5 * qLow0
         + b3 * rLow2 + b4 * rLow1 + b5 * rLow0;
      d5 = shared + a0 * qHigh2 + a1 * qHigh1 + a2 * qHigh0
         + b0 * rHigh2 + b1 * rHigh1 + b2 * rHigh0;

      // With B = 2^22, h < B + 2048 and q < B + 128 per limb. Even d0
      // (one normal and five wrapped terms per product) is below 304*B^2.
      // The sums and signed intermediates are exact below 2^53. Each
      // first carry fits in 31 bits. Propagate all six in parallel.
      u0 = (d0 & mask) + 20 * ((d5 * inverse) | 0);
      u1 = (d1 & mask) + ((d0 * inverse) | 0);
      u2 = (d2 & mask) + ((d1 * inverse) | 0);
      u3 = (d3 & mask) + ((d2 * inverse) | 0);
      u4 = (d4 & mask) + ((d3 * inverse) | 0);
      u5 = (d5 & mask) + ((d4 * inverse) | 0);
      // d5 < 19*B^2 gives u0 < 381*B. Since d4 < 76*B^2, u5 < 77*B.
      // The second pass restores the h bound, including 20 times the wrap.
      h0 = (u0 & mask) + 20 * (u5 >>> 22);
      h1 = (u1 & mask) + (u0 >>> 22);
      h2 = (u2 & mask) + (u1 >>> 22);
      h3 = (u3 & mask) + (u2 >>> 22);
      h4 = (u4 & mask) + (u3 >>> 22);
      h5 = (u5 & mask) + (u4 >>> 22);
    }

    w[34] = h0; w[35] = h1; w[36] = h2;
    w[37] = h3; w[38] = h4; w[39] = h5;
  }

  function update(p, n, partial) {
    // A short secretbox block already contains its terminating byte.
    // For complete blocks set bit 128 in the sixth limb.
    if (n >= 256 && !partial) {
      var wholePairs = n & ~31;
      updatePairs(p, wholePairs);
      if (n === wholePairs) return;
      p += wholePairs;
      n -= wholePairs;
    }
    var mask = 4194303, inverse = 1 / 4194304;
    var t0, t1, t2, t3;
    var r0 = w[24], r1 = w[25], r2 = w[26];
    var r3 = w[27], r4 = w[28], r5 = w[29];
    var low0 = 20 * r3 - r0, low1 = 20 * r4 - r1, low2 = 20 * r5 - r2;
    var high0 = r3 - r0, high1 = r4 - r1, high2 = r5 - r2;
    var h0 = w[34], h1 = w[35], h2 = w[36];
    var h3 = w[37], h4 = w[38], h5 = w[39];
    var i, end = p + n, highBit = partial ? 0 : 262144;
    var a0, a1, a2, a3, a4, a5, sum0, sum1, sum2, shared, wrap;
    var d0, d1, d2, d3, d4, d5, u0, u1, u2, u3, u4, u5;

    for (; p < end; p += 16) {
      i = p >>> 2;
      t0 = w[i]; t1 = w[i + 1]; t2 = w[i + 2]; t3 = w[i + 3];
      a0 = h0 + (t0 & mask);
      a1 = h1 + (((t0 >>> 22) | (t1 << 10)) & mask);
      a2 = h2 + (((t1 >>> 12) | (t2 << 20)) & mask);
      a3 = h3 + ((t2 >>> 2) & mask);
      a4 = h4 + (((t2 >>> 24) | (t3 << 8)) & mask);
      a5 = h5 + ((t3 >>> 14) | highBit);

      // Use the same split product and carry bounds as updatePairs.
      sum0 = a0 + a3; sum1 = a1 + a4; sum2 = a2 + a5;
      shared = sum0 * r0;
      wrap = sum1 * r2 + sum2 * r1;
      d0 = shared + a3 * low0 + 20 * (wrap + a1 * high2 + a2 * high1);
      d3 = shared + a0 * high0 + wrap + a4 * low2 + a5 * low1;

      shared = sum0 * r1 + sum1 * r0;
      wrap = sum2 * r2;
      d1 = shared + a3 * low1 + a4 * low0 + 20 * (wrap + a2 * high2);
      d4 = shared + a0 * high1 + a1 * high0 + wrap + a5 * low2;

      shared = sum0 * r2 + sum1 * r1 + sum2 * r0;
      d2 = shared + a3 * low2 + a4 * low1 + a5 * low0;
      d5 = shared + a0 * high2 + a1 * high1 + a2 * high0;

      u0 = (d0 & mask) + 20 * ((d5 * inverse) | 0);
      u1 = (d1 & mask) + ((d0 * inverse) | 0);
      u2 = (d2 & mask) + ((d1 * inverse) | 0);
      u3 = (d3 & mask) + ((d2 * inverse) | 0);
      u4 = (d4 & mask) + ((d3 * inverse) | 0);
      u5 = (d5 & mask) + ((d4 * inverse) | 0);

      h0 = (u0 & mask) + 20 * (u5 >>> 22);
      h1 = (u1 & mask) + (u0 >>> 22);
      h2 = (u2 & mask) + (u1 >>> 22);
      h3 = (u3 & mask) + (u2 >>> 22);
      h4 = (u4 & mask) + (u3 >>> 22);
      h5 = (u5 & mask) + (u4 >>> 22);
    }

    w[34] = h0; w[35] = h1; w[36] = h2;
    w[37] = h3; w[38] = h4; w[39] = h5;
  }

  function finish() {
    var mask = 4194303;
    // Normalize the last carries and fold multiples of 2^130 back to five.
    var h0 = w[34], h1 = w[35] + (h0 >>> 22);
    var h2 = w[36] + (h1 >>> 22), h3 = w[37] + (h2 >>> 22);
    var h4 = w[38] + (h3 >>> 22), h5 = w[39] + (h4 >>> 22);
    h0 = (h0 & mask) + 5 * (h5 >>> 20);
    h1 &= mask; h2 &= mask; h3 &= mask; h4 &= mask; h5 &= 1048575;

    // h is now less than 2p. The carry from h + 5 selects the final
    // reduction. Only the low 128 bits of the sum with the pad survive.
    var c = (h0 + 5) >>> 22;
    c = (c + h1) >>> 22; c = (c + h2) >>> 22;
    c = (c + h3) >>> 22; c = (c + h4) >>> 22;
    c = (c + h5) >>> 20;
    // Add the loose low limb so its final carry reaches the next word.
    c = c * 5 + h0 + ((h1 << 22) >>> 0) + w[20];
    w[44] = c;
    c = (((h1 >>> 10) | (h2 << 12)) >>> 0) + w[21] + Math.floor(c / 4294967296);
    w[45] = c;
    c = (((h2 >>> 20) | (h3 << 2) | (h4 << 24)) >>> 0) + w[22] + Math.floor(c / 4294967296);
    w[46] = c;
    w[47] = (((h4 >>> 8) | (h5 << 14)) >>> 0) + w[23] + Math.floor(c / 4294967296);
  }
  return { k: key, u: update, f: finish };
};
