// Salsa20/20 with a 64-bit block counter; XSalsa derives its subkey in the wrapper.
#include "chacha-layout.h"
#define ROT(x,n) (((x) << (n)) | ((x) >> (32-(n))))
#define QR(a,b,c,d) do { \
  b ^= ROT(a+d,7); c ^= ROT(b+a,9); d ^= ROT(c+b,13); a ^= ROT(d+c,18); \
} while (0)
EXPORT("r") void stream(u32 p, u32 n, u32 low, u32 high) {
  u32 k0=KEY[0], k1=KEY[1], k2=KEY[2], k3=KEY[3];
  u32 k4=KEY[4], k5=KEY[5], k6=KEY[6], k7=KEY[7];
  u32 n0=NONCE[0], n1=NONCE[1];
  while (n) {
    u32 x0=0x61707865,x1=k0,x2=k1,x3=k2,x4=k3,x5=0x3320646e,x6=n0,x7=n1;
    u32 x8=low,x9=high,x10=0x79622d32,x11=k4,x12=k5,x13=k6,x14=k7,x15=0x6b206574;
    #pragma clang loop unroll_count(5)
    for (u32 i=0; i<10; i++) {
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
#define POLY_PARTIAL
#include "poly1305.h"
