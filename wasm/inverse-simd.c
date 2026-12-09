// Copyright 2019 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// Adapted from BoringSSL aes_nohw.cc.inc: Boolean S-box and MixColumns.
// This Wasm implementation uses explicit SIMD intrinsics, local bitplanes,
// CBC chaining, and a scalar tail in the JS dispatcher.
// See NOTICE and licenses/Apache-2.0.txt.

#include "layout.h"
#include <wasm_simd128.h>
// Eight 16-byte bitplanes for each of at most 15 expanded round keys.
#define XOR(a,b) wasm_v128_xor(a,b)
// A swizzle reuses each MixColumns permutation across rounds and bitplanes.
#define ROW1(v) wasm_i8x16_swizzle(v, wasm_i8x16_const(1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12))
#define ROW2(v) wasm_i8x16_swizzle(v, wasm_i8x16_const(2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13))
#define SHIFT(v) wasm_i8x16_shuffle(v,v,0,13,10,7,4,1,14,11,8,5,2,15,12,9,6,3)
#define SWAP(a,b,s,m) do { \
  v128_t t = wasm_v128_and(XOR(wasm_u32x4_shr(a,s),b),wasm_i8x16_splat(m)); \
  a = XOR(a,wasm_i32x4_shl(t,s)); b = XOR(b,t); \
} while (0)
// Explicit setup after scalar key expansion. Keep setup compact to reserve
// the module budget for the inverse AES loop.
EXPORT("k") __attribute__((minsize)) void key(u32 nr) {
  for (u32 r=0;r<=nr;r++) {
    v128_t v=wasm_v128_load(EK+4*r);
    for (u32 j=0;j<8;j++) {
      v128_t mask=wasm_i8x16_splat(1u<<j);
      wasm_v128_store(BK+128*r+16*j,wasm_i8x16_eq(wasm_v128_and(v,mask),mask));
    }
  }
}
// Multiply the little-endian XTS tweak by x, including polynomial reduction.
INLINE v128_t next_tweak(v128_t tweak) {
  v128_t carry = wasm_i32x4_shr(tweak, 31);
  carry = wasm_i32x4_shuffle(carry, carry, 3, 0, 1, 2);
  carry = wasm_v128_and(carry, wasm_i32x4_const(135, 1, 1, 1));
  return wasm_v128_xor(wasm_i32x4_shl(tweak, 1), carry);
}
// Whole batches of eight blocks: ecb=0 chains CBC, 1 runs independent blocks,
// and 2 applies final XTS whitening. CBC preserves IV for the scalar tail.
EXPORT("r") void run(u32 p,u32 n,u32 nr,u32 ecb) {
  v128_t mask=wasm_i32x4_splat(-(ecb == 0));
  v128_t prev=wasm_v128_and(wasm_v128_load(IV),mask);
  for (u32 pos=0;pos<n;pos+=128) {
    v128_t q0=wasm_v128_load((u8 *)(p+pos+0));
    v128_t q1=wasm_v128_load((u8 *)(p+pos+16));
    v128_t q2=wasm_v128_load((u8 *)(p+pos+32));
    v128_t q3=wasm_v128_load((u8 *)(p+pos+48));
    v128_t q4=wasm_v128_load((u8 *)(p+pos+64));
    v128_t q5=wasm_v128_load((u8 *)(p+pos+80));
    v128_t q6=wasm_v128_load((u8 *)(p+pos+96));
    v128_t q7=wasm_v128_load((u8 *)(p+pos+112));
    // Transpose between blocks and local bitplanes.
    SWAP(q0,q1,1,85);
    SWAP(q2,q3,1,85);
    SWAP(q4,q5,1,85);
    SWAP(q6,q7,1,85);
    SWAP(q0,q2,2,51);
    SWAP(q1,q3,2,51);
    SWAP(q4,q6,2,51);
    SWAP(q5,q7,2,51);
    SWAP(q0,q4,4,15);
    SWAP(q1,q5,4,15);
    SWAP(q2,q6,4,15);
    SWAP(q3,q7,4,15);
    q0=XOR(q0,wasm_v128_load(BK+128*nr+0));
    q1=XOR(q1,wasm_v128_load(BK+128*nr+16));
    q2=XOR(q2,wasm_v128_load(BK+128*nr+32));
    q3=XOR(q3,wasm_v128_load(BK+128*nr+48));
    q4=XOR(q4,wasm_v128_load(BK+128*nr+64));
    q5=XOR(q5,wasm_v128_load(BK+128*nr+80));
    q6=XOR(q6,wasm_v128_load(BK+128*nr+96));
    q7=XOR(q7,wasm_v128_load(BK+128*nr+112));
    for (u32 r=nr;r--;) {
      q0=SHIFT(q0);
      q1=SHIFT(q1);
      q2=SHIFT(q2);
      q3=SHIFT(q3);
      q4=SHIFT(q4);
      q5=SHIFT(q5);
      q6=SHIFT(q6);
      q7=SHIFT(q7);
      {
        // Combine the inverse-affine map with the S-box input XOR network.
        // Each linear map below uses 35 XORs; the nonlinear core is unchanged.
        v128_t ones = wasm_i32x4_splat(-1);
        v128_t inputMix0 = wasm_v128_xor(q6, ones);
        v128_t inputMix1 = wasm_v128_xor(q0, q1);
        v128_t inputMix2 = wasm_v128_xor(q4, inputMix0);
        v128_t inputMix3 = wasm_v128_xor(q3, q4);
        v128_t inputMix4 = wasm_v128_xor(q2, q7);
        v128_t inputMix5 = wasm_v128_xor(ones, inputMix3);
        v128_t inputMix6 = wasm_v128_xor(q3, inputMix0);
        v128_t inputMix7 = wasm_v128_xor(q7, inputMix2);
        v128_t inputMix8 = wasm_v128_xor(q4, q6);
        v128_t inputMix9 = wasm_v128_xor(q0, q3);
        v128_t inputMix10 = wasm_v128_xor(q7, inputMix0);
        v128_t inputMix11 = wasm_v128_xor(inputMix1, inputMix6);
        v128_t inputMix12 = wasm_v128_xor(inputMix1, inputMix2);
        v128_t inputMix13 = wasm_v128_xor(q5, inputMix8);
        v128_t x7 = wasm_v128_xor(wasm_v128_xor(q5, ones), inputMix4);
        v128_t y1 = wasm_v128_xor(q0, inputMix5);
        v128_t y10 = wasm_v128_xor(wasm_v128_xor(q6, q7), inputMix9);
        v128_t y11 = wasm_v128_xor(inputMix4, inputMix12);
        v128_t y12 = wasm_v128_xor(inputMix1, inputMix10);
        v128_t y13 = wasm_v128_xor(inputMix1, inputMix3);
        v128_t y14 = wasm_v128_xor(q3, inputMix7);
        v128_t y15 = wasm_v128_xor(q2, inputMix13);
        v128_t y16 = wasm_v128_xor(wasm_v128_xor(q1, q5), inputMix6);
        v128_t y17 = wasm_v128_xor(wasm_v128_xor(q1, q2), inputMix5);
        v128_t y18 = wasm_v128_xor(q5, inputMix5);
        v128_t y19 = wasm_v128_xor(ones, inputMix9);
        v128_t y2 = inputMix11;
        v128_t y20 = wasm_v128_xor(inputMix4, inputMix11);
        v128_t y21 = wasm_v128_xor(wasm_v128_xor(q0, q5), inputMix2);
        v128_t y3 = wasm_v128_xor(q4, q7);
        v128_t y4 = inputMix12;
        v128_t y5 = inputMix2;
        v128_t y6 = inputMix7;
        v128_t y7 = wasm_v128_xor(inputMix1, inputMix13);
        v128_t y8 = inputMix10;
        v128_t y9 = inputMix3;
        v128_t t2 = wasm_v128_and(y12, y15);
        v128_t t3 = wasm_v128_and(y3, y6);
        v128_t t4 = wasm_v128_xor(t3, t2);
        v128_t t5 = wasm_v128_and(y4, x7);
        v128_t t6 = wasm_v128_xor(t5, t2);
        v128_t t7 = wasm_v128_and(y13, y16);
        v128_t t8 = wasm_v128_and(y5, y1);
        v128_t t9 = wasm_v128_xor(t8, t7);
        v128_t t10 = wasm_v128_and(y2, y7);
        v128_t t11 = wasm_v128_xor(t10, t7);
        v128_t t12 = wasm_v128_and(y9, y11);
        v128_t t13 = wasm_v128_and(y14, y17);
        v128_t t14 = wasm_v128_xor(t13, t12);
        v128_t t15 = wasm_v128_and(y8, y10);
        v128_t t16 = wasm_v128_xor(t15, t12);
        v128_t t17 = wasm_v128_xor(t4, t14);
        v128_t t18 = wasm_v128_xor(t6, t16);
        v128_t t19 = wasm_v128_xor(t9, t14);
        v128_t t20 = wasm_v128_xor(t11, t16);
        v128_t t21 = wasm_v128_xor(t17, y20);
        v128_t t22 = wasm_v128_xor(t18, y19);
        v128_t t23 = wasm_v128_xor(t19, y21);
        v128_t t24 = wasm_v128_xor(t20, y18);
        v128_t t25 = wasm_v128_xor(t21, t22);
        v128_t t26 = wasm_v128_and(t21, t23);
        v128_t t27 = wasm_v128_xor(t24, t26);
        v128_t t28 = wasm_v128_and(t25, t27);
        v128_t t29 = wasm_v128_xor(t28, t22);
        v128_t t30 = wasm_v128_xor(t23, t24);
        v128_t t31 = wasm_v128_xor(t22, t26);
        v128_t t32 = wasm_v128_and(t31, t30);
        v128_t t33 = wasm_v128_xor(t32, t24);
        v128_t t34 = wasm_v128_xor(t23, t33);
        v128_t t35 = wasm_v128_xor(t27, t33);
        v128_t t36 = wasm_v128_and(t24, t35);
        v128_t t37 = wasm_v128_xor(t36, t34);
        v128_t t38 = wasm_v128_xor(t27, t36);
        v128_t t39 = wasm_v128_and(t29, t38);
        v128_t t40 = wasm_v128_xor(t25, t39);
        v128_t t41 = wasm_v128_xor(t40, t37);
        v128_t t42 = wasm_v128_xor(t29, t33);
        v128_t t43 = wasm_v128_xor(t29, t40);
        v128_t t44 = wasm_v128_xor(t33, t37);
        v128_t t45 = wasm_v128_xor(t42, t41);
        v128_t z0 = wasm_v128_and(t44, y15);
        v128_t z1 = wasm_v128_and(t37, y6);
        v128_t z2 = wasm_v128_and(t33, x7);
        v128_t z3 = wasm_v128_and(t43, y16);
        v128_t z4 = wasm_v128_and(t40, y1);
        v128_t z5 = wasm_v128_and(t29, y7);
        v128_t z6 = wasm_v128_and(t42, y11);
        v128_t z7 = wasm_v128_and(t45, y17);
        v128_t z8 = wasm_v128_and(t41, y10);
        v128_t z9 = wasm_v128_and(t44, y12);
        v128_t z10 = wasm_v128_and(t37, y3);
        v128_t z11 = wasm_v128_and(t33, y4);
        v128_t z12 = wasm_v128_and(t43, y13);
        v128_t z13 = wasm_v128_and(t40, y5);
        v128_t z14 = wasm_v128_and(t29, y2);
        v128_t z15 = wasm_v128_and(t42, y9);
        v128_t z16 = wasm_v128_and(t45, y14);
        v128_t z17 = wasm_v128_and(t41, y8);

        // Combine the S-box output XOR network with the inverse-affine map.
        v128_t outputMix0 = wasm_v128_xor(z6, z15);
        v128_t outputMix1 = wasm_v128_xor(z13, outputMix0);
        v128_t outputMix2 = wasm_v128_xor(z12, outputMix1);
        v128_t outputMix3 = wasm_v128_xor(z16, outputMix2);
        v128_t outputMix4 = wasm_v128_xor(z3, z4);
        v128_t outputMix5 = wasm_v128_xor(z8, outputMix3);
        v128_t outputMix6 = wasm_v128_xor(z2, z10);
        v128_t outputMix7 = wasm_v128_xor(z1, outputMix4);
        v128_t outputMix8 = wasm_v128_xor(z4, z5);
        v128_t outputMix9 = wasm_v128_xor(z9, z17);
        v128_t outputMix10 = wasm_v128_xor(z8, outputMix6);
        v128_t outputMix11 = wasm_v128_xor(z14, outputMix10);
        v128_t outputMix12 = wasm_v128_xor(z0, outputMix5);
        v128_t outputMix13 = wasm_v128_xor(outputMix7, outputMix11);
        v128_t result0 = wasm_v128_xor(wasm_v128_xor(z11, z15), outputMix9);
        v128_t result1 = wasm_v128_xor(wasm_v128_xor(z7, outputMix3), outputMix4);
        v128_t result2 = wasm_v128_xor(wasm_v128_xor(z1, outputMix8), outputMix12);
        v128_t result3 = wasm_v128_xor(
          wasm_v128_xor(wasm_v128_xor(z0, z7), wasm_v128_xor(z11, z17)),
          wasm_v128_xor(wasm_v128_xor(outputMix2, outputMix6), outputMix8));
        v128_t result4 = wasm_v128_xor(z2, outputMix12);
        v128_t result5 = wasm_v128_xor(
          wasm_v128_xor(wasm_v128_xor(z11, z12), wasm_v128_xor(z16, outputMix0)), outputMix13);
        v128_t result6 = wasm_v128_xor(wasm_v128_xor(outputMix1, outputMix9), outputMix13);
        v128_t result7 = wasm_v128_xor(wasm_v128_xor(z3, z5), outputMix5);
        q0 = result0;
        q1 = result1;
        q2 = result2;
        q3 = result3;
        q4 = result4;
        q5 = result5;
        q6 = result6;
        q7 = result7;
      }
      q0=XOR(q0,wasm_v128_load(BK+128*r+0));
      q1=XOR(q1,wasm_v128_load(BK+128*r+16));
      q2=XOR(q2,wasm_v128_load(BK+128*r+32));
      q3=XOR(q3,wasm_v128_load(BK+128*r+48));
      q4=XOR(q4,wasm_v128_load(BK+128*r+64));
      q5=XOR(q5,wasm_v128_load(BK+128*r+80));
      q6=XOR(q6,wasm_v128_load(BK+128*r+96));
      q7=XOR(q7,wasm_v128_load(BK+128*r+112));
      // The last inverse round omits InvMixColumns.
      if (r) {
        {
          v128_t a0 = q0;
          v128_t a1 = q1;
          v128_t a2 = q2;
          v128_t a3 = q3;
          v128_t a4 = q4;
          v128_t a5 = q5;
          v128_t a6 = q6;
          v128_t a7 = q7;

          v128_t a0_r0 = wasm_v128_xor(a0, ROW2(a0));
          v128_t a1_r1 = wasm_v128_xor(a1, ROW2(a1));
          v128_t a2_r2 = wasm_v128_xor(a2, ROW2(a2));
          v128_t a3_r3 = wasm_v128_xor(a3, ROW2(a3));
          v128_t a4_r4 = wasm_v128_xor(a4, ROW2(a4));
          v128_t a5_r5 = wasm_v128_xor(a5, ROW2(a5));
          v128_t a6_r6 = wasm_v128_xor(a6, ROW2(a6));
          v128_t a7_r7 = wasm_v128_xor(a7, ROW2(a7));

          q0 = wasm_v128_xor(a0, a6_r6);
          q1 = wasm_v128_xor(a1, wasm_v128_xor(a6_r6, a7_r7));
          q2 = wasm_v128_xor(a2, wasm_v128_xor(a0_r0, a7_r7));
          q3 = wasm_v128_xor(a3, wasm_v128_xor(a1_r1, a6_r6));
          q4 = wasm_v128_xor(wasm_v128_xor(a4, a2_r2), wasm_v128_xor(a6_r6, a7_r7));
          q5 = wasm_v128_xor(a5, wasm_v128_xor(a3_r3, a7_r7));
          q6 = wasm_v128_xor(a6, a4_r4);
          q7 = wasm_v128_xor(a7, a5_r5);

        }
        {
          v128_t a0 = q0;
          v128_t a1 = q1;
          v128_t a2 = q2;
          v128_t a3 = q3;
          v128_t a4 = q4;
          v128_t a5 = q5;
          v128_t a6 = q6;
          v128_t a7 = q7;

          v128_t r0 = ROW1(a0);
          v128_t a0_r0 = wasm_v128_xor(a0, r0);
          v128_t r1 = ROW1(a1);
          v128_t a1_r1 = wasm_v128_xor(a1, r1);
          v128_t r2 = ROW1(a2);
          v128_t a2_r2 = wasm_v128_xor(a2, r2);
          v128_t r3 = ROW1(a3);
          v128_t a3_r3 = wasm_v128_xor(a3, r3);
          v128_t r4 = ROW1(a4);
          v128_t a4_r4 = wasm_v128_xor(a4, r4);
          v128_t r5 = ROW1(a5);
          v128_t a5_r5 = wasm_v128_xor(a5, r5);
          v128_t r6 = ROW1(a6);
          v128_t a6_r6 = wasm_v128_xor(a6, r6);
          v128_t r7 = ROW1(a7);
          v128_t a7_r7 = wasm_v128_xor(a7, r7);

          q0 = wasm_v128_xor(wasm_v128_xor(a7_r7, r0), ROW2(a0_r0));
          q1 = wasm_v128_xor(wasm_v128_xor(a0_r0, a7_r7), wasm_v128_xor(r1, ROW2(a1_r1)));
          q2 = wasm_v128_xor(wasm_v128_xor(a1_r1, r2), ROW2(a2_r2));
          q3 = wasm_v128_xor(wasm_v128_xor(a2_r2, a7_r7), wasm_v128_xor(r3, ROW2(a3_r3)));
          q4 = wasm_v128_xor(wasm_v128_xor(a3_r3, a7_r7), wasm_v128_xor(r4, ROW2(a4_r4)));
          q5 = wasm_v128_xor(wasm_v128_xor(a4_r4, r5), ROW2(a5_r5));
          q6 = wasm_v128_xor(wasm_v128_xor(a5_r5, r6), ROW2(a6_r6));
          q7 = wasm_v128_xor(wasm_v128_xor(a6_r6, r7), ROW2(a7_r7));
        }
      }
    }
    // Transpose between blocks and local bitplanes.
    SWAP(q0,q1,1,85);
    SWAP(q2,q3,1,85);
    SWAP(q4,q5,1,85);
    SWAP(q6,q7,1,85);
    SWAP(q0,q2,2,51);
    SWAP(q1,q3,2,51);
    SWAP(q4,q6,2,51);
    SWAP(q5,q7,2,51);
    SWAP(q0,q4,4,15);
    SWAP(q1,q5,4,15);
    SWAP(q2,q6,4,15);
    SWAP(q3,q7,4,15);
    if (ecb == 2) {
      v128_t tweak = wasm_v128_load(HASH);
      q0 = XOR(q0, tweak);
      tweak = next_tweak(tweak);
      q1 = XOR(q1, tweak);
      tweak = next_tweak(tweak);
      q2 = XOR(q2, tweak);
      tweak = next_tweak(tweak);
      q3 = XOR(q3, tweak);
      tweak = next_tweak(tweak);
      q4 = XOR(q4, tweak);
      tweak = next_tweak(tweak);
      q5 = XOR(q5, tweak);
      tweak = next_tweak(tweak);
      q6 = XOR(q6, tweak);
      tweak = next_tweak(tweak);
      q7 = XOR(q7, tweak);
      tweak = next_tweak(tweak);
      wasm_v128_store(HASH, tweak);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 0));
      wasm_v128_store((u8 *)(p + pos + 0), XOR(q0, prev));
      prev = wasm_v128_and(next,mask);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 16));
      wasm_v128_store((u8 *)(p + pos + 16), XOR(q1, prev));
      prev = wasm_v128_and(next,mask);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 32));
      wasm_v128_store((u8 *)(p + pos + 32), XOR(q2, prev));
      prev = wasm_v128_and(next,mask);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 48));
      wasm_v128_store((u8 *)(p + pos + 48), XOR(q3, prev));
      prev = wasm_v128_and(next,mask);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 64));
      wasm_v128_store((u8 *)(p + pos + 64), XOR(q4, prev));
      prev = wasm_v128_and(next,mask);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 80));
      wasm_v128_store((u8 *)(p + pos + 80), XOR(q5, prev));
      prev = wasm_v128_and(next,mask);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 96));
      wasm_v128_store((u8 *)(p + pos + 96), XOR(q6, prev));
      prev = wasm_v128_and(next,mask);
    }
    {
      v128_t next = wasm_v128_load((u8 *)(p + pos + 112));
      wasm_v128_store((u8 *)(p + pos + 112), XOR(q7, prev));
      prev = wasm_v128_and(next,mask);
    }
  }
  wasm_v128_store(IV,prev);
}
