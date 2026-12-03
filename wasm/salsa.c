// Salsa20/20 with a 64-bit block counter and XSalsa subkey derivation.
#include "chacha-layout.h"
#define ROT(x,n) (((x) << (n)) | ((x) >> (32-(n))))
#define QR(a,b,c,d) do { \
  b ^= ROT(a+d,7); c ^= ROT(b+a,9); d ^= ROT(c+b,13); a ^= ROT(d+c,18); \
} while (0)
EXPORT("r") __attribute__((noinline)) void stream(u32 p, u32 n, u32 low, u32 high) {
  u32 k0=KEY[0], k1=KEY[1], k2=KEY[2], k3=KEY[3];
  u32 k4=KEY[4], k5=KEY[5], k6=KEY[6], k7=KEY[7];
  u32 n0=NONCE[0], n1=NONCE[1];
  // The first two columns use the counter. Compute the other two once per window.
  u32 a2=0x79622d32,b2=k7,c2=k1,d2=n0;
  u32 a3=0x6b206574,b3=k2,c3=n1,d3=k4;
  QR(a2,b2,c2,d2); QR(a3,b3,c3,d3);
  while (n) {
    u32 x0=0x61707865,x1=k0,x2=c2,x3=b3,x4=k3,x5=0x3320646e,x6=d2,x7=c3;
    u32 x8=low,x9=high,x10=a2,x11=d3,x12=k5,x13=k6,x14=b2,x15=a3;
    QR(x0,x4,x8,x12); QR(x5,x9,x13,x1);
    QR(x0,x1,x2,x3); QR(x5,x6,x7,x4); QR(x10,x11,x8,x9); QR(x15,x12,x13,x14);
    #pragma clang loop unroll_count(3)
    for (u32 i=0; i<9; i++) {
      QR(x0,x4,x8,x12); QR(x5,x9,x13,x1); QR(x10,x14,x2,x6); QR(x15,x3,x7,x11);
      QR(x0,x1,x2,x3); QR(x5,x6,x7,x4); QR(x10,x11,x8,x9); QR(x15,x12,x13,x14);
    }
    u32 *out=(u32 *)p;
    out[0]^=x0+0x61707865; out[1]^=x1+k0; out[2]^=x2+k1; out[3]^=x3+k2;
    out[4]^=x4+k3; out[5]^=x5+0x3320646e; out[6]^=x6+n0; out[7]^=x7+n1;
    out[8]^=x8+low; out[9]^=x9+high; out[10]^=x10+0x79622d32; out[11]^=x11+k4;
    out[12]^=x12+k5; out[13]^=x13+k6; out[14]^=x14+k7; out[15]^=x15+0x6b206574;
    p+=64; n=n>64?n-64:0; low++; high+=low==0;
  }
}
// HSalsa uses the same permutation without feed-forward. The complete nonce
// is at 32..55; master key and scratch stay in the existing fixed state.
EXPORT("h") void derive(void) {
  u32 *key = (u32 *)KEY, *nonce = (u32 *)NONCE, *x = (u32 *)64;
  u32 low = nonce[2], high = nonce[3];
  for (u32 i = 0; i < 8; i++) key[i] = ((u32 *)224)[i];
  for (u32 i = 0; i < 8; i++) ((u64 *)64)[i] = 0;
  stream(64, 64, low, high);
  key[0] = x[0] - 0x61707865; key[1] = x[5] - 0x3320646e;
  key[2] = x[10] - 0x79622d32; key[3] = x[15] - 0x6b206574;
  key[4] = x[6] - nonce[0]; key[5] = x[7] - nonce[1];
  key[6] = x[8] - low; key[7] = x[9] - high;
  nonce[0] = nonce[4]; nonce[1] = nonce[5];
  for (u32 i = 0; i < 8; i++) ((u64 *)64)[i] = 0;
}
// Keep key setup shared by begin and consume_key without duplicated code.
__attribute__((noinline)) void auth_key(void);
#define POLY_PARTIAL
#include "poly1305.h"

EXPORT("b") void begin(void) {
  for (u32 i = 0; i < 8; i++) ((u64 *)64)[i] = 0;
  stream(64, 64, 0, 0); auth_key();
}

// Clear consumed authenticator state after the caller has copied or checked the tag.
EXPORT("z") void auth_clear(void) {
  #pragma clang loop unroll(disable)
  for(u32 p=64;p<192;p+=8)*(u64 *)p=0;
}

// Consume the first 32 stream bytes as the one-time authenticator key.
EXPORT("c") void consume_key(void) {
  for (u32 i = 0; i < 4; i++) {
    ((u64 *)64)[i] = ((u64 *)256)[i];
    ((u64 *)256)[i] = 0;
  }
  auth_key();
}
