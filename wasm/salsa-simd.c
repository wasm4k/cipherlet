// Four independent Salsa blocks in SIMD lanes. The wrapper supplies complete
// 256-byte batches and delegates small inputs and tails to scalar Salsa.
#include "chacha-layout.h"
#include <wasm_simd128.h>
#define ADD wasm_i32x4_add
#define XOR wasm_v128_xor
#define ROL(x,n) wasm_v128_or(wasm_i32x4_shl(x,n),wasm_u32x4_shr(x,32-n))
#define QR(a,b,c,d) do { b=XOR(b,ROL(ADD(a,d),7)); c=XOR(c,ROL(ADD(b,a),9)); d=XOR(d,ROL(ADD(c,b),13)); a=XOR(a,ROL(ADD(d,c),18)); } while(0)
static inline __attribute__((always_inline)) void transpose(u32 p,v128_t a,v128_t b,v128_t c,v128_t d) {
  v128_t u=wasm_i32x4_shuffle(a,b,0,4,1,5),v=wasm_i32x4_shuffle(c,d,0,4,1,5);
  v128_t w=wasm_i32x4_shuffle(a,b,2,6,3,7),x=wasm_i32x4_shuffle(c,d,2,6,3,7);
  wasm_v128_store((void*)p,XOR(wasm_v128_load((void*)p),wasm_i32x4_shuffle(u,v,0,1,4,5)));
  wasm_v128_store((void*)(p+64),XOR(wasm_v128_load((void*)(p+64)),wasm_i32x4_shuffle(u,v,2,3,6,7)));
  wasm_v128_store((void*)(p+128),XOR(wasm_v128_load((void*)(p+128)),wasm_i32x4_shuffle(w,x,0,1,4,5)));
  wasm_v128_store((void*)(p+192),XOR(wasm_v128_load((void*)(p+192)),wasm_i32x4_shuffle(w,x,2,3,6,7)));
}
EXPORT("r") void stream(u32 p,u32 n,u32 low,u32 high) {
  v128_t k0=wasm_i32x4_splat(0x61707865),k1=wasm_i32x4_splat(KEY[0]),k2=wasm_i32x4_splat(KEY[1]),k3=wasm_i32x4_splat(KEY[2]);
  v128_t k4=wasm_i32x4_splat(KEY[3]),k5=wasm_i32x4_splat(0x3320646e),k6=wasm_i32x4_splat(NONCE[0]),k7=wasm_i32x4_splat(NONCE[1]);
  v128_t k10=wasm_i32x4_splat(0x79622d32),k11=wasm_i32x4_splat(KEY[4]),k12=wasm_i32x4_splat(KEY[5]);
  v128_t k13=wasm_i32x4_splat(KEY[6]),k14=wasm_i32x4_splat(KEY[7]),k15=wasm_i32x4_splat(0x6b206574);
  for (;n;n-=256,p+=256) {
    v128_t k8=ADD(wasm_i32x4_splat(low),wasm_i32x4_const(0,1,2,3));
    v128_t k9=wasm_i32x4_sub(wasm_i32x4_splat(high),wasm_u32x4_lt(k8,wasm_i32x4_splat(low)));
    v128_t x0=k0,x1=k1,x2=k2,x3=k3,x4=k4,x5=k5,x6=k6,x7=k7,x8=k8,x9=k9,x10=k10,x11=k11,x12=k12,x13=k13,x14=k14,x15=k15;
    #pragma clang loop unroll_count(2)
    for(u32 i=0;i<10;i++) {
      QR(x0,x4,x8,x12); QR(x5,x9,x13,x1); QR(x10,x14,x2,x6); QR(x15,x3,x7,x11);
      QR(x0,x1,x2,x3); QR(x5,x6,x7,x4); QR(x10,x11,x8,x9); QR(x15,x12,x13,x14);
    }
    transpose(p,ADD(x0,k0),ADD(x1,k1),ADD(x2,k2),ADD(x3,k3));
    transpose(p+16,ADD(x4,k4),ADD(x5,k5),ADD(x6,k6),ADD(x7,k7));
    transpose(p+32,ADD(x8,k8),ADD(x9,k9),ADD(x10,k10),ADD(x11,k11));
    transpose(p+48,ADD(x12,k12),ADD(x13,k13),ADD(x14,k14),ADD(x15,k15));
    low+=4;high+=low<4;
  }
}
