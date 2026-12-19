// Four independent ChaCha blocks in SIMD lanes; small() handles the final
// one to three blocks. Payload tails are private and rounded to complete blocks.
#include "chacha-layout.h"
#include <wasm_simd128.h>
#define ADD wasm_i32x4_add
#define XOR wasm_v128_xor
#define R16(x) wasm_i8x16_swizzle(x,mask16)
// A constant swizzle lets V8 reuse the byte-rotate mask across quarter rounds.
#define R8(x) wasm_i8x16_swizzle(x,mask8)
#define ROL(x,n) wasm_v128_or(wasm_i32x4_shl(x,n),wasm_u32x4_shr(x,32-n))
#define VQR(a,b,c,d) do { a=ADD(a,b); d=R16(XOR(d,a)); c=ADD(c,d); b=ROL(XOR(b,c),12); a=ADD(a,b); d=R8(XOR(d,a)); c=ADD(c,d); b=ROL(XOR(b,c),7); } while(0)
#define ROT(x,n) (((x)<<(n))|((x)>>(32-(n))))
#define SCALAR_QR(a,b,c,d) do {a+=b;d=ROT(d^a,16);c+=d;b=ROT(b^c,12);a+=b;d=ROT(d^a,8);c+=d;b=ROT(b^c,7);}while(0)
static __attribute__((noinline, minsize)) void small(u32 p,u32 n,u32 counter,int derive) {
  v128_t mask16=wasm_i8x16_const(2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13);
  v128_t mask8=wasm_i8x16_const(3,0,1,2,7,4,5,6,11,8,9,10,15,12,13,14);
  const u32 *key=derive?(const u32 *)224:KEY;
  v128_t k0=wasm_v128_load(key),k1=wasm_v128_load(key+4);
  v128_t sigma=wasm_i32x4_const(0x61707865,0x3320646e,0x79622d32,0x6b206574);
  v128_t nonce=derive?wasm_v128_load(NONCE):wasm_i32x4_make(0,NONCE[0],NONCE[1],NONCE[2]);
  for (u32 end=p+n;p<end;p+=64,counter++) {
    v128_t last=derive?nonce:wasm_i32x4_replace_lane(nonce,0,counter),a=sigma,b=k0,c=k1,d=last;
    #pragma clang loop unroll(disable)
    for(u32 i=0;i<10;i++) {
      VQR(a,b,c,d);
      b=wasm_i32x4_shuffle(b,b,1,2,3,0); c=wasm_i32x4_shuffle(c,c,2,3,0,1); d=wasm_i32x4_shuffle(d,d,3,0,1,2);
      VQR(a,b,c,d);
      b=wasm_i32x4_shuffle(b,b,3,0,1,2); c=wasm_i32x4_shuffle(c,c,2,3,0,1); d=wasm_i32x4_shuffle(d,d,1,2,3,0);
    }
    if (derive) {
      // HChaCha20 omits feed-forward and uses the first and last state rows.
      wasm_v128_store((void *)0,a);
      wasm_v128_store((void *)16,d);
      *(u32 *)32=0;
      ((u32 *)36)[0]=NONCE[4];
      ((u32 *)36)[1]=NONCE[5];
      return;
    }
    wasm_v128_store((void*)p,XOR(wasm_v128_load((void*)p),ADD(a,sigma)));
    wasm_v128_store((void*)(p+16),XOR(wasm_v128_load((void*)(p+16)),ADD(b,k0)));
    wasm_v128_store((void*)(p+32),XOR(wasm_v128_load((void*)(p+32)),ADD(c,k1)));
    wasm_v128_store((void*)(p+48),XOR(wasm_v128_load((void*)(p+48)),ADD(d,last)));
  }
}

static inline __attribute__((always_inline)) void transpose(u32 p,v128_t a,v128_t b,v128_t c,v128_t d) {
  v128_t u=wasm_i32x4_shuffle(a,b,0,4,1,5),v=wasm_i32x4_shuffle(c,d,0,4,1,5);
  v128_t w=wasm_i32x4_shuffle(a,b,2,6,3,7),x=wasm_i32x4_shuffle(c,d,2,6,3,7);
  wasm_v128_store((void*)p,XOR(wasm_v128_load((void*)p),wasm_i32x4_shuffle(u,v,0,1,4,5)));
  wasm_v128_store((void*)(p+64),XOR(wasm_v128_load((void*)(p+64)),wasm_i32x4_shuffle(u,v,2,3,6,7)));
  wasm_v128_store((void*)(p+128),XOR(wasm_v128_load((void*)(p+128)),wasm_i32x4_shuffle(w,x,0,1,4,5)));
  wasm_v128_store((void*)(p+192),XOR(wasm_v128_load((void*)(p+192)),wasm_i32x4_shuffle(w,x,2,3,6,7)));
}
static __attribute__((noinline)) void store_group(u32 p, v128_t a, v128_t b, v128_t c, v128_t d) {
  transpose(p, a, b, c, d);
}

EXPORT("r") void stream(u32 p,u32 n,u32 counter) {
  if (n < 256) { small(p, n, counter, 0); return; }
  v128_t mask16=wasm_i8x16_const(2,3,0,1,6,7,4,5,10,11,8,9,14,15,12,13);
  v128_t mask8=wasm_i8x16_const(3,0,1,2,7,4,5,6,11,8,9,10,15,12,13,14);
  v128_t k0=wasm_i32x4_splat(0x61707865);
  v128_t k1=wasm_i32x4_splat(0x3320646e);
  v128_t k2=wasm_i32x4_splat(0x79622d32);
  v128_t k3=wasm_i32x4_splat(0x6b206574);
  v128_t k4=wasm_i32x4_splat(KEY[0]);
  v128_t k5=wasm_i32x4_splat(KEY[1]);
  v128_t k6=wasm_i32x4_splat(KEY[2]);
  v128_t k7=wasm_i32x4_splat(KEY[3]);
  v128_t k8=wasm_i32x4_splat(KEY[4]);
  v128_t k9=wasm_i32x4_splat(KEY[5]);
  v128_t k10=wasm_i32x4_splat(KEY[6]);
  v128_t k11=wasm_i32x4_splat(KEY[7]);
  v128_t k13=wasm_i32x4_splat(NONCE[0]);
  v128_t k14=wasm_i32x4_splat(NONCE[1]);
  v128_t k15=wasm_i32x4_splat(NONCE[2]);
  // These three columns do not depend on the block counter. Compute them
  // once with scalar arithmetic, then broadcast across the four block lanes.
  u32 ca1=0x3320646e,cb1=KEY[1],cc1=KEY[5],cd1=NONCE[0];
  SCALAR_QR(ca1,cb1,cc1,cd1);
  v128_t a1=wasm_i32x4_splat(ca1),b1=wasm_i32x4_splat(cb1),c1=wasm_i32x4_splat(cc1),d1=wasm_i32x4_splat(cd1);
  u32 ca2=0x79622d32,cb2=KEY[2],cc2=KEY[6],cd2=NONCE[1];
  SCALAR_QR(ca2,cb2,cc2,cd2);
  v128_t a2=wasm_i32x4_splat(ca2),b2=wasm_i32x4_splat(cb2),c2=wasm_i32x4_splat(cc2),d2=wasm_i32x4_splat(cd2);
  u32 ca3=0x6b206574,cb3=KEY[3],cc3=KEY[7],cd3=NONCE[2];
  SCALAR_QR(ca3,cb3,cc3,cd3);
  v128_t a3=wasm_i32x4_splat(ca3),b3=wasm_i32x4_splat(cb3),c3=wasm_i32x4_splat(cc3),d3=wasm_i32x4_splat(cd3);
  for (;n>=256;n-=256,p+=256,counter+=4) {
    v128_t k12=wasm_i32x4_add(wasm_i32x4_splat(counter),wasm_i32x4_const(0,1,2,3));
    v128_t x0=k0;
    v128_t x1=a1;
    v128_t x2=a2;
    v128_t x3=a3;
    v128_t x4=k4;
    v128_t x5=b1;
    v128_t x6=b2;
    v128_t x7=b3;
    v128_t x8=k8;
    v128_t x9=c1;
    v128_t x10=c2;
    v128_t x11=c3;
    v128_t x12=k12;
    v128_t x13=d1;
    v128_t x14=d2;
    v128_t x15=d3;
    VQR(x0,x4,x8,x12);
    for (u32 round = 0; ; round++) {
      VQR(x0,x5,x10,x15);
      VQR(x1,x6,x11,x12);
      VQR(x2,x7,x8,x13);
      VQR(x3,x4,x9,x14);
      if (round == 9) break;
      VQR(x0,x4,x8,x12);
      VQR(x1,x5,x9,x13);
      VQR(x2,x6,x10,x14);
      VQR(x3,x7,x11,x15);
    }
    transpose(p+0,ADD(x0,k0),ADD(x1,k1),ADD(x2,k2),ADD(x3,k3));
    transpose(p+16,ADD(x4,k4),ADD(x5,k5),ADD(x6,k6),ADD(x7,k7));
    store_group(p+32,ADD(x8,k8),ADD(x9,k9),ADD(x10,k10),ADD(x11,k11));
    store_group(p+48,ADD(x12,k12),ADD(x13,k13),ADD(x14,k14),ADD(x15,k15));
  }
  if(n)small(p,n,counter,0);
}

// Derive an XChaCha20 subkey and replace the 24-byte nonce with the IETF form.
EXPORT("h") void derive_key(void) { small(0,64,0,1); }

#undef EXPORT
#define EXPORT(name) __attribute__((export_name(name), minsize))
#define COMPACT_POLY
__attribute__((noinline)) void auth_key(void);
#include "poly1305.h"

EXPORT("b") void begin(void) {
  wasm_v128_store(PK, wasm_i32x4_splat(0));
  wasm_v128_store(PK + 4, wasm_i32x4_splat(0));
  small(64, 64, 0, 0);
  auth_key();
}

EXPORT("e") __attribute__((minsize)) void encrypt(u32 n, u32 counter) {
  stream(256, n, counter);
  u32 padded = (n + 15) & ~15u;
  for (u32 i = n; i < padded; i++) ((u8 *)256)[i] = 0;
  auth_update(256, padded);
}
