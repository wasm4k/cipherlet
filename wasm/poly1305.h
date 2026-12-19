// Copyright (c) 2017-2020, Loup Vaillant
// SPDX-License-Identifier: BSD-2-Clause
// Radix-2^32 arithmetic adapted from Monocypher 4.0.2; see NOTICE and
// licenses/BSD-2-Clause.txt. Four full words and a small top limb avoid
// overlapping input-bit extraction. Clamped r bounds every product sum below
// 2^64, and each update leaves h4 <= 4. All temporaries are Wasm locals.
EXPORT("k") void auth_key(void) {
  R[0]=PK[0]&0x0fffffff;R[1]=PK[1]&0x0ffffffc;
  R[2]=PK[2]&0x0ffffffc;R[3]=PK[3]&0x0ffffffc;
  H[0]=H[1]=H[2]=H[3]=H[4]=0;
}
#ifndef POLY1305_UPDATE_EXPORT
#define POLY1305_UPDATE_EXPORT(name) EXPORT(name)
#define POLY1305_DEFAULT_UPDATE_EXPORT
#endif
POLY1305_UPDATE_EXPORT("u") void auth_update(u32 p,u32 n) {
  u64 r0=R[0],r1=R[1],r2=R[2],r3=R[3];
  // Clamping makes r1..r3 divisible by four; fold 2^130 to five.
  u64 q0=(r0>>2)*5,q1=r1+(r1>>2),q2=r2+(r2>>2),q3=r3+(r3>>2);
  u32 q4=(u32)r0&3;
  u32 h0=H[0],h1=H[1],h2=H[2],h3=H[3],h4=H[4];
  // Amortize loop overhead while keeping the shared module within its size cap.
  #ifdef COMPACT_POLY
  #pragma clang loop unroll(disable)
  #else
  #pragma clang loop unroll_count(2)
  #endif
  for(u32 end=p+n;p<end;p+=16) {
    const u32 *m=(const u32*)p;
    u64 a=(u64)h0+m[0],b=(u64)h1+m[1],c=(u64)h2+m[2],d=(u64)h3+m[3];
#ifdef POLY_PARTIAL
    // The caller appends 0x01 and zero-pads a short secretbox block.
    u32 e=h4+(end-p>=16);
#else
    u32 e=h4+1;
#endif
    u64 t0=a*r0+b*q3+c*q2+d*q1+e*q0;
    u64 t1=a*r1+b*r0+c*q3+d*q2+e*q1;
    u64 t2=a*r2+b*r1+c*r0+d*q3+e*q2;
    u64 t3=a*r3+b*r2+c*r1+d*r0+e*q3;
    // top <= 0x7ffffff5, so its folded contribution still fits in u32.
    u32 top=(u32)(t3>>32)+e*q4;
    u64 carry=(u64)(u32)t0+(top>>2)*5u;
    h0=(u32)carry;
#ifdef COMPACT_POLY
    // The clamped products leave room for a full carry in t1 and t2.
    // t3's upper word has already been folded into the low limb.
    carry=(carry>>32)+t1+(t0>>32);h1=(u32)carry;
    carry=(carry>>32)+t2;h2=(u32)carry;
    carry=(carry>>32)+(u32)t3;h3=(u32)carry;
#else
    carry=(carry>>32)+(u32)t1+(t0>>32);h1=(u32)carry;
    carry=(carry>>32)+(u32)t2+(t1>>32);h2=(u32)carry;
    carry=(carry>>32)+(u32)t3+(t2>>32);h3=(u32)carry;
#endif
    h4=(u32)(carry>>32)+(top&3);
  }
  H[0]=h0;H[1]=h1;H[2]=h2;H[3]=h3;H[4]=h4;
}
#ifdef POLY1305_DEFAULT_UPDATE_EXPORT
#undef POLY1305_UPDATE_EXPORT
#undef POLY1305_DEFAULT_UPDATE_EXPORT
#endif
// Canonical reduction and pad addition, without a secret-dependent branch.
EXPORT("f") void auth_finish(void) {
  u64 c=(u64)H[0]+5;
  c=(c>>32)+H[1];c=(c>>32)+H[2];c=(c>>32)+H[3];
  c=(((c>>32)+H[4])>>2)*5;
  for(u32 i=0;i<4;i++){c+=(u64)H[i]+PK[4+i];TAG[i]=(u32)c;c>>=32;}
}
