#include "layout.h"

EXPORT("t") void tables(void) {
  for (u32 i = 0; i < 256; i++) {
    u32 s = IS[i], s2 = xt(s), s4 = xt(s2), s8 = xt(s4);
    u32 v = (s8^s4^s2) | ((s8^s)<<8) | ((s8^s4^s)<<16) | ((s8^s2^s)<<24);
    TD[i] = v; TD[256+i] = rot(v,8); TD[512+i] = rot(v,16); TD[768+i] = rot(v,24);
  }
}
EXPORT("k") void key(u32 nr) {
  for (u32 r = 0; r <= nr; r++) {
    for (u32 j = 0; j < 4; j++) {
      u32 x = EK[4*(nr-r)+j];
      if (r && r != nr)
        x = TD[S[x&255]] ^ TD[256+S[(x>>8)&255]] ^ TD[512+S[(x>>16)&255]] ^ TD[768+S[x>>24]];
      DK[4*r+j] = x;
    }
  }
}
#define ROUND(a,b,c,d) (TD[(a)&255] ^ TD[256+(((b)>>8)&255)] ^ TD[512+(((c)>>16)&255)] ^ TD[768+((d)>>24)])
#define LAST(a,b,c,d) (IS[(a)&255] | (IS[((b)>>8)&255]<<8) | (IS[((c)>>16)&255]<<16) | ((u32)IS[(d)>>24]<<24))

EXPORT("r") void run(u32 p, u32 n, u32 nr) {
  __builtin_assume(nr == 10 || nr == 12 || nr == 14);
  u32 c0 = IV[0], c1 = IV[1], c2 = IV[2], c3 = IV[3];
  for (u32 pos = 0; pos < n; pos += 16) {
    u8 *q = (u8 *)(p + pos);
    u32 i0 = load(q), i1 = load(q+4), i2 = load(q+8), i3 = load(q+12);
    u32 a = i0 ^ DK[0], b = i1 ^ DK[1], c = i2 ^ DK[2], d = i3 ^ DK[3];
    u32 first0 = ROUND(a,d,c,b) ^ DK[4], first1 = ROUND(b,a,d,c) ^ DK[5];
    u32 first2 = ROUND(c,b,a,d) ^ DK[6], first3 = ROUND(d,c,b,a) ^ DK[7];
    a = first0; b = first1; c = first2; d = first3;
    for (u32 r = 8; r < 4 * nr; r += 8) {
      u32 x = ROUND(a,d,c,b) ^ DK[r], y = ROUND(b,a,d,c) ^ DK[r+1];
      u32 z = ROUND(c,b,a,d) ^ DK[r+2], w = ROUND(d,c,b,a) ^ DK[r+3];
      a = ROUND(x,w,z,y) ^ DK[r+4]; b = ROUND(y,x,w,z) ^ DK[r+5];
      c = ROUND(z,y,x,w) ^ DK[r+6]; d = ROUND(w,z,y,x) ^ DK[r+7];
    }
    save(q, LAST(a,d,c,b) ^ DK[4*nr] ^ c0);
    save(q+4, LAST(b,a,d,c) ^ DK[4*nr+1] ^ c1);
    save(q+8, LAST(c,b,a,d) ^ DK[4*nr+2] ^ c2);
    save(q+12, LAST(d,c,b,a) ^ DK[4*nr+3] ^ c3);
    c0 = i0; c1 = i1; c2 = i2; c3 = i3;
  }
}
