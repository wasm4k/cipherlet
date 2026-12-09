// Copyright 2019 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// Adapted from BoringSSL aes_nohw.cc.inc: Boolean S-box and MixColumns.
// This Wasm implementation uses explicit SIMD intrinsics, local bitplanes,
// direct counter construction, and a scalar prefix/tail in the JS dispatcher.
// See NOTICE and licenses/Apache-2.0.txt.

#include "layout.h"
#include <wasm_simd128.h>
// Eight 16-byte bitplanes for each of at most 15 expanded round keys.
#define XOR(a,b) wasm_v128_xor(a,b)
// A swizzle reuses each MixColumns permutation across rounds and bitplanes.
#define ROW1(v) wasm_i8x16_swizzle(v, wasm_i8x16_const(1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12))
#define ROW2(v) wasm_i8x16_swizzle(v, wasm_i8x16_const(2,3,0,1, 6,7,4,5, 10,11,8,9, 14,15,12,13))
// Reuse the ShiftRows permutation across all eight bitplanes.
#define SHIFT(v) wasm_i8x16_swizzle(v,shiftMask)
#define SWAP(a,b,s,m) do { \
  v128_t t = wasm_v128_and(XOR(wasm_u32x4_shr(a,s),b),wasm_i8x16_splat(m)); \
  a = XOR(a,wasm_i32x4_shl(t,s)); b = XOR(b,t); \
} while(0)
// Explicit setup after scalar key expansion. Keep setup compact to reserve
// the module budget for the AES and GHASH loops.
EXPORT("k") __attribute__((minsize)) void key(u32 nr) {
  for(u32 r=0;r<=nr;r++) {
    v128_t v=wasm_v128_load(EK+4*r);
    for(u32 j=0;j<8;j++) {
      v128_t mask=wasm_i8x16_splat(1u<<j);
      wasm_v128_store(BK+128*r+16*j,wasm_i8x16_eq(wasm_v128_and(v,mask),mask));
    }
  }
}
#ifdef CRYPTO4K_AES_ECB
// Multiply a little-endian XTS tweak by x in GF(2^128). Arithmetic shifts
// produce all-one carry lanes; masks select the reduction polynomial or bit.
INLINE v128_t next_tweak(v128_t tweak) {
  v128_t carry = wasm_i32x4_shr(tweak, 31);
  carry = wasm_i32x4_shuffle(carry, carry, 3, 0, 1, 2);
  carry = wasm_v128_and(carry, wasm_i32x4_const(135, 1, 1, 1));
  return wasm_v128_xor(wasm_i32x4_shl(tweak, 1), carry);
}
// Complete XTS batches: whiten at the loads/stores and advance HASH's tweak.
EXPORT("r") void run(u32 p,u32 n,u32 nr) {
  v128_t shiftMask=wasm_i8x16_const(0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11);
  for(u32 pos=0;pos<n;pos+=128) {
    v128_t tweak = wasm_v128_load(HASH);
    v128_t q0 = XOR(wasm_v128_load((u8 *)(p + pos + 0)), tweak);
    tweak = next_tweak(tweak);
    v128_t q1 = XOR(wasm_v128_load((u8 *)(p + pos + 16)), tweak);
    tweak = next_tweak(tweak);
    v128_t q2 = XOR(wasm_v128_load((u8 *)(p + pos + 32)), tweak);
    tweak = next_tweak(tweak);
    v128_t q3 = XOR(wasm_v128_load((u8 *)(p + pos + 48)), tweak);
    tweak = next_tweak(tweak);
    v128_t q4 = XOR(wasm_v128_load((u8 *)(p + pos + 64)), tweak);
    tweak = next_tweak(tweak);
    v128_t q5 = XOR(wasm_v128_load((u8 *)(p + pos + 80)), tweak);
    tweak = next_tweak(tweak);
    v128_t q6 = XOR(wasm_v128_load((u8 *)(p + pos + 96)), tweak);
    tweak = next_tweak(tweak);
    v128_t q7 = XOR(wasm_v128_load((u8 *)(p + pos + 112)), tweak);
    // Transpose eight ordinary AES blocks into local bitplanes.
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
#else
// Requires a counter aligned to eight, whole batches, no low-word wrap.
EXPORT("r") void run(u32 p,u32 n,u32 nr) {
  v128_t shiftMask=wasm_i8x16_const(0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11);
  u32 low=__builtin_bswap32(IV[3]);
  v128_t counter=wasm_v128_load(IV);
  for(u32 pos=0;pos<n;pos+=128,low+=8) {
    counter=wasm_i32x4_replace_lane(counter,3,__builtin_bswap32(low));
    v128_t q0=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(1)),wasm_i8x16_splat(1));
    v128_t q1=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(2)),wasm_i8x16_splat(2));
    v128_t q2=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(4)),wasm_i8x16_splat(4));
    v128_t q3=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(8)),wasm_i8x16_splat(8));
    v128_t q4=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(16)),wasm_i8x16_splat(16));
    v128_t q5=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(32)),wasm_i8x16_splat(32));
    v128_t q6=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(64)),wasm_i8x16_splat(64));
    v128_t q7=wasm_i8x16_eq(wasm_v128_and(counter,wasm_i8x16_splat(-128)),wasm_i8x16_splat(-128));
    // The low three counter bits enumerate lanes 0..7 as 0xaa/0xcc/0xf0.
    q0=wasm_i8x16_replace_lane(q0,15,-86);
    q1=wasm_i8x16_replace_lane(q1,15,-52);
    q2=wasm_i8x16_replace_lane(q2,15,-16);
#endif
    q0=XOR(q0,wasm_v128_load(BK+0));
    q1=XOR(q1,wasm_v128_load(BK+16));
    q2=XOR(q2,wasm_v128_load(BK+32));
    q3=XOR(q3,wasm_v128_load(BK+48));
    q4=XOR(q4,wasm_v128_load(BK+64));
    q5=XOR(q5,wasm_v128_load(BK+80));
    q6=XOR(q6,wasm_v128_load(BK+96));
    q7=XOR(q7,wasm_v128_load(BK+112));
    for(u32 r=1;r<=nr;r++) {
      {
        // Boyar-Peralta S-box circuit; q0 is the least significant bitplane.
        v128_t x0 = q7;
        v128_t x1 = q6;
        v128_t x2 = q5;
        v128_t x3 = q4;
        v128_t x4 = q3;
        v128_t x5 = q2;
        v128_t x6 = q1;
        v128_t x7 = q0;

        v128_t y14 = wasm_v128_xor(x3, x5);
        v128_t y13 = wasm_v128_xor(x0, x6);
        v128_t y9 = wasm_v128_xor(x0, x3);
        v128_t y8 = wasm_v128_xor(x0, x5);
        v128_t t0 = wasm_v128_xor(x1, x2);
        v128_t y1 = wasm_v128_xor(t0, x7);
        v128_t y4 = wasm_v128_xor(y1, x3);
        v128_t y12 = wasm_v128_xor(y13, y14);
        v128_t y2 = wasm_v128_xor(y1, x0);
        v128_t y5 = wasm_v128_xor(y1, x6);
        v128_t y3 = wasm_v128_xor(y5, y8);
        v128_t t1 = wasm_v128_xor(x4, y12);
        v128_t y15 = wasm_v128_xor(t1, x5);
        v128_t y20 = wasm_v128_xor(t1, x1);
        v128_t y6 = wasm_v128_xor(y15, x7);
        v128_t y10 = wasm_v128_xor(y15, t0);
        v128_t y11 = wasm_v128_xor(y20, y9);
        v128_t y7 = wasm_v128_xor(x7, y11);
        v128_t y17 = wasm_v128_xor(y10, y11);
        v128_t y19 = wasm_v128_xor(y10, y8);
        v128_t y16 = wasm_v128_xor(t0, y11);
        v128_t y21 = wasm_v128_xor(y13, y16);
        v128_t y18 = wasm_v128_xor(x0, y16);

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

        v128_t t46 = wasm_v128_xor(z15, z16);
        v128_t t47 = wasm_v128_xor(z10, z11);
        v128_t t48 = wasm_v128_xor(z5, z13);
        v128_t t49 = wasm_v128_xor(z9, z10);
        v128_t t50 = wasm_v128_xor(z2, z12);
        v128_t t51 = wasm_v128_xor(z2, z5);
        v128_t t52 = wasm_v128_xor(z7, z8);
        v128_t t53 = wasm_v128_xor(z0, z3);
        v128_t t54 = wasm_v128_xor(z6, z7);
        v128_t t55 = wasm_v128_xor(z16, z17);
        v128_t t56 = wasm_v128_xor(z12, t48);
        v128_t t57 = wasm_v128_xor(t50, t53);
        v128_t t58 = wasm_v128_xor(z4, t46);
        v128_t t59 = wasm_v128_xor(z3, t54);
        v128_t t60 = wasm_v128_xor(t46, t57);
        v128_t t61 = wasm_v128_xor(z14, t57);
        v128_t t62 = wasm_v128_xor(t52, t58);
        v128_t t63 = wasm_v128_xor(t49, t58);
        v128_t t64 = wasm_v128_xor(z4, t59);
        v128_t t65 = wasm_v128_xor(t61, t62);
        v128_t t66 = wasm_v128_xor(z1, t63);
        v128_t s0 = wasm_v128_xor(t59, t63);
        v128_t s6 = wasm_v128_xor(t56, wasm_v128_not(t62));
        v128_t s7 = wasm_v128_xor(t48, wasm_v128_not(t60));
        v128_t t67 = wasm_v128_xor(t64, t65);
        v128_t s3 = wasm_v128_xor(t53, t66);
        v128_t s4 = wasm_v128_xor(t51, t66);
        v128_t s5 = wasm_v128_xor(t47, t65);
        v128_t s1 = wasm_v128_xor(t64, wasm_v128_not(s3));
        v128_t s2 = wasm_v128_xor(t55, wasm_v128_not(t67));

        q0 = s7;
        q1 = s6;
        q2 = s5;
        q3 = s4;
        q4 = s3;
        q5 = s2;
        q6 = s1;
        q7 = s0;
      }
      q0=SHIFT(q0);
      q1=SHIFT(q1);
      q2=SHIFT(q2);
      q3=SHIFT(q3);
      q4=SHIFT(q4);
      q5=SHIFT(q5);
      q6=SHIFT(q6);
      q7=SHIFT(q7);
      if(r!=nr) {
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

        q0 = XOR(XOR(a7_r7, r0), ROW2(a0_r0));
        q1 = XOR(XOR(a0_r0, a7_r7), XOR(r1, ROW2(a1_r1)));
        q2 = XOR(XOR(a1_r1, r2), ROW2(a2_r2));
        q3 = XOR(XOR(a2_r2, a7_r7), XOR(r3, ROW2(a3_r3)));
        q4 = XOR(XOR(a3_r3, a7_r7), XOR(r4, ROW2(a4_r4)));
        q5 = XOR(XOR(a4_r4, r5), ROW2(a5_r5));
        q6 = XOR(XOR(a5_r5, r6), ROW2(a6_r6));
        q7 = XOR(XOR(a6_r6, r7), ROW2(a7_r7));
      }
      q0=XOR(q0,wasm_v128_load(BK+128*r+0));
      q1=XOR(q1,wasm_v128_load(BK+128*r+16));
      q2=XOR(q2,wasm_v128_load(BK+128*r+32));
      q3=XOR(q3,wasm_v128_load(BK+128*r+48));
      q4=XOR(q4,wasm_v128_load(BK+128*r+64));
      q5=XOR(q5,wasm_v128_load(BK+128*r+80));
      q6=XOR(q6,wasm_v128_load(BK+128*r+96));
      q7=XOR(q7,wasm_v128_load(BK+128*r+112));
    }
    // Transpose eight bitplanes back into eight ordinary AES blocks.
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
#ifdef CRYPTO4K_AES_ECB
    tweak = wasm_v128_load(HASH);
    wasm_v128_store((u8 *)(p + pos + 0), XOR(q0, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store((u8 *)(p + pos + 16), XOR(q1, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store((u8 *)(p + pos + 32), XOR(q2, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store((u8 *)(p + pos + 48), XOR(q3, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store((u8 *)(p + pos + 64), XOR(q4, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store((u8 *)(p + pos + 80), XOR(q5, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store((u8 *)(p + pos + 96), XOR(q6, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store((u8 *)(p + pos + 112), XOR(q7, tweak));
    tweak = next_tweak(tweak);
    wasm_v128_store(HASH, tweak);
#else
    wasm_v128_store((u8 *)(p+pos+0),XOR(q0,wasm_v128_load((u8 *)(p+pos+0))));
    wasm_v128_store((u8 *)(p+pos+16),XOR(q1,wasm_v128_load((u8 *)(p+pos+16))));
    wasm_v128_store((u8 *)(p+pos+32),XOR(q2,wasm_v128_load((u8 *)(p+pos+32))));
    wasm_v128_store((u8 *)(p+pos+48),XOR(q3,wasm_v128_load((u8 *)(p+pos+48))));
    wasm_v128_store((u8 *)(p+pos+64),XOR(q4,wasm_v128_load((u8 *)(p+pos+64))));
    wasm_v128_store((u8 *)(p+pos+80),XOR(q5,wasm_v128_load((u8 *)(p+pos+80))));
    wasm_v128_store((u8 *)(p+pos+96),XOR(q6,wasm_v128_load((u8 *)(p+pos+96))));
    wasm_v128_store((u8 *)(p+pos+112),XOR(q7,wasm_v128_load((u8 *)(p+pos+112))));
#endif
  }
}

#ifndef CRYPTO4K_AES_ECB
// Manual SIMD: table entries and the accumulator are full 128-bit values.
// Lane masking follows StringZilla's padded-block approach; see NOTICE.
EXPORT("u") void update(u32 p, u32 n) {
  v128_t state = wasm_v128_load(HASH);
  for (u32 pos = 0; pos < n; pos += 16) {
    u8 *q = (u8 *)(p+pos);
    // The private input window reserves room for a complete final block.
    v128_t block = wasm_v128_load(q);
    if (n-pos < 16) {
      v128_t lanes = wasm_i8x16_const(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15);
      block = wasm_v128_and(block,wasm_u8x16_lt(lanes,wasm_i8x16_splat(n-pos)));
    }
    state = wasm_v128_xor(state,block);
    // Lane immediates avoid extracting and shifting two scalar 64-bit words.
#define ENTRY(i) wasm_v128_load(GH+512*(i)+2*wasm_u8x16_extract_lane(state,i))
    v128_t sum = ENTRY(0);
#define ABSORB(i) sum = wasm_v128_xor(sum,ENTRY(i))
    ABSORB(1); ABSORB(2); ABSORB(3); ABSORB(4); ABSORB(5);
    ABSORB(6); ABSORB(7); ABSORB(8); ABSORB(9); ABSORB(10);
    ABSORB(11); ABSORB(12); ABSORB(13); ABSORB(14); ABSORB(15);
#undef ABSORB
#undef ENTRY
    state = sum;
  }
  wasm_v128_store(HASH,state);
}

#endif
