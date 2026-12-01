// RFC 8439: IETF ChaCha20 and the Poly1305 AEAD authenticator.
// Explicit fixed state; every round and multiplication temporary is a local.
#include "chacha-layout.h"
#define ROT(x,n) (((x) << (n)) | ((x) >> (32-(n))))
#define QR(a,b,c,d) do { \
  a += b; d ^= a; d = ROT(d,16); c += d; b ^= c; b = ROT(b,12); \
  a += b; d ^= a; d = ROT(d,8); c += d; b ^= c; b = ROT(b,7); \
} while (0)

EXPORT("r") __attribute__((noinline)) void stream(u32 p, u32 n, u32 counter) {
  u32 k0=KEY[0], k1=KEY[1], k2=KEY[2], k3=KEY[3];
  u32 k4=KEY[4], k5=KEY[5], k6=KEY[6], k7=KEY[7];
  u32 n0=NONCE[0], n1=NONCE[1], n2=NONCE[2];
  // Only the first column depends on the counter in the first column round.
  // Cache the other three columns once for this bounded window.
  u32 a1=0x3320646e,b1=k1,c1=k5,d1=n0;
  u32 a2=0x79622d32,b2=k2,c2=k6,d2=n1;
  u32 a3=0x6b206574,b3=k3,c3=k7,d3=n2;
  QR(a1,b1,c1,d1);QR(a2,b2,c2,d2);QR(a3,b3,c3,d3);
  while (n) {
    u32 x0=0x61707865, x1=0x3320646e, x2=0x79622d32, x3=0x6b206574;
    u32 x4=k0, x5=k1, x6=k2, x7=k3, x8=k4, x9=k5, x10=k6, x11=k7;
    u32 x12=counter, x13=n0, x14=n1, x15=n2;
    x1=a1;x5=b1;x9=c1;x13=d1;
    x2=a2;x6=b2;x10=c2;x14=d2;
    x3=a3;x7=b3;x11=c3;x15=d3;
    QR(x0,x4,x8,x12);
    QR(x0,x5,x10,x15); QR(x1,x6,x11,x12); QR(x2,x7,x8,x13); QR(x3,x4,x9,x14);
    #pragma clang loop unroll_count(2)
    for (u32 i=0; i<9; i++) {
      QR(x0,x4,x8,x12); QR(x1,x5,x9,x13); QR(x2,x6,x10,x14); QR(x3,x7,x11,x15);
      QR(x0,x5,x10,x15); QR(x1,x6,x11,x12); QR(x2,x7,x8,x13); QR(x3,x4,x9,x14);
    }
    // Round the private payload up to a full block. The fixed window reserves
    // this tail; only the requested bytes are copied to the caller.
    u32 *out=(u32 *)p;
    out[0] ^= x0 + 0x61707865;
    out[1] ^= x1 + 0x3320646e;
    out[2] ^= x2 + 0x79622d32;
    out[3] ^= x3 + 0x6b206574;
    out[4] ^= x4 + k0;
    out[5] ^= x5 + k1;
    out[6] ^= x6 + k2;
    out[7] ^= x7 + k3;
    out[8] ^= x8 + k4;
    out[9] ^= x9 + k5;
    out[10] ^= x10 + k6;
    out[11] ^= x11 + k7;
    out[12] ^= x12 + counter;
    out[13] ^= x13 + n0;
    out[14] ^= x14 + n1;
    out[15] ^= x15 + n2;
    p+=64; n=n>64 ? n-64 : 0; counter++;
  }
}

// HChaCha shares the scalar permutation. The complete nonce is at 32..55;
// subtract feed-forward from a zero-input block and retain the original key.
EXPORT("h") void derive(void) {
  u32 *key = (u32 *)KEY, *nonce = (u32 *)NONCE, *x = (u32 *)64;
  u32 counter = nonce[0];
  for (u32 i = 0; i < 8; i++) key[i] = ((u32 *)224)[i];
  nonce[0] = nonce[1]; nonce[1] = nonce[2]; nonce[2] = nonce[3];
  for (u32 i = 0; i < 8; i++) ((u64 *)64)[i] = 0;
  stream(64, 64, counter);
  key[0] = x[0] - 0x61707865; key[1] = x[1] - 0x3320646e;
  key[2] = x[2] - 0x79622d32; key[3] = x[3] - 0x6b206574;
  key[4] = x[12] - counter; key[5] = x[13] - nonce[0];
  key[6] = x[14] - nonce[1]; key[7] = x[15] - nonce[2];
  nonce[0] = 0; nonce[1] = nonce[4]; nonce[2] = nonce[5];
  for (u32 i = 0; i < 8; i++) ((u64 *)64)[i] = 0;
}

#include "poly1305.h"

// Generate the per-message authenticator key inside the existing module.
EXPORT("b") void begin(void) {
  for (u32 i = 0; i < 8; i++) ((u64 *)64)[i] = 0;
  stream(64, 64, 0); auth_key();
}
