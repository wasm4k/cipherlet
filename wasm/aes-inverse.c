#include "layout.h"
EXPORT("k") void key(u32 nk) {
  u32 rc = 1;
  for (u32 i = nk; i < 4 * (nk + 7); i++) {
    u32 t = EK[i - 1];
    if (i % nk == 0) { t = sub(rot(t, 24)) ^ rc; rc = xt(rc); }
    else if (nk == 8 && i % nk == 4) t = sub(t);
    EK[i] = EK[i - nk] ^ t;
  }
}


EXPORT("t") void inverse_box(void){for(u32 i=0;i<256;i++) IS[S[i]]=i;}
#include "layout.h"

EXPORT("l") void inverse_tables(void) {
  for (u32 i = 0; i < 256; i++) {
    u32 s = IS[i], s2 = xt(s), s4 = xt(s2), s8 = xt(s4);
    u32 v = (s8^s4^s2) | ((s8^s)<<8) | ((s8^s4^s)<<16) | ((s8^s2^s)<<24);
    TD[i] = v; TD[256+i] = rot(v,8); TD[512+i] = rot(v,16); TD[768+i] = rot(v,24);
  }
}
EXPORT("i") void inverse_key(u32 nr) {
  for (u32 r = 0; r <= nr; r++) {
    for (u32 j = 0; j < 4; j++) {
      u32 x = EK[4*(nr-r)+j];
      if (r && r != nr)
        x = TD[S[x&255]] ^ TD[256+S[(x>>8)&255]] ^ TD[512+S[(x>>16)&255]] ^ TD[768+S[x>>24]];
      DK[4*r+j] = x;
    }
  }
}
#define WORD(x,shift,base) (*(u32 *)(base + (((x) >> (shift)) & 1020)))
#define ROUND(a,b,c,d) (WORD((a)<<2,0,4608) ^ WORD(b,6,5632) ^ WORD(c,14,6656) ^ WORD(d,22,7680))
#define LAST(a,b,c,d) (IS[(a)&255] | (IS[((b)>>8)&255]<<8) | (IS[((c)>>16)&255]<<16) | ((u32)IS[(d)>>24]<<24))
#define STEP(r) do { \
  u32 x = ROUND(a,d,c,b) ^ DK[r], y = ROUND(b,a,d,c) ^ DK[(r)+1]; \
  u32 z = ROUND(c,b,a,d) ^ DK[(r)+2], w = ROUND(d,c,b,a) ^ DK[(r)+3]; \
  a = x; b = y; c = z; d = w; \
} while (0)

// ecb=1 omits CBC chaining for XTS; CBC and key wrapping pass zero.
EXPORT("d") __attribute__((noinline)) void run(u32 p, u32 n, u32 nr, u32 ecb) {
  __builtin_assume(nr == 10 || nr == 12 || nr == 14);
  u32 mask = -(ecb == 0);
  u32 c0 = IV[0] & mask, c1 = IV[1] & mask, c2 = IV[2] & mask, c3 = IV[3] & mask;
  for (u32 pos = 0; pos < n; pos += 16) {
    u8 *q = (u8 *)(p + pos);
    u32 i0 = load(q), i1 = load(q+4), i2 = load(q+8), i3 = load(q+12);
    u32 a = i0 ^ DK[0], b = i1 ^ DK[1], c = i2 ^ DK[2], d = i3 ^ DK[3];
    STEP(4);
    u32 r = 8;
    if (nr == 12) { STEP(8); STEP(12); r = 16; }
    for (; r < 4 * nr; r += 16) { STEP(r); STEP(r+4); STEP(r+8); STEP(r+12); }
    save(q, LAST(a,d,c,b) ^ DK[4*nr] ^ c0);
    save(q+4, LAST(b,a,d,c) ^ DK[4*nr+1] ^ c1);
    save(q+8, LAST(c,b,a,d) ^ DK[4*nr+2] ^ c2);
    save(q+12, LAST(d,c,b,a) ^ DK[4*nr+3] ^ c3);
    c0 = i0 & mask; c1 = i1 & mask; c2 = i2 & mask; c3 = i3 & mask;
  }
}

// RFC 3394 semiblock loop; scratch is explicit fixed state, never a C stack.
EXPORT("v") void wrap(u32 p, u32 n, u32 nr) {
  u32 *a=(u32 *)p, *s=(u32 *)SCRATCH;
  u32 c0=a[0], c1=a[1], count=n/8;
  // Unrolling six wraps duplicates calls and exceeds the module budget.
  #pragma clang loop unroll(disable)
  for (u32 j=6;j>0;j--) for (u32 i=count;i>0;i--) {
    u32 *q=(u32 *)(p+8*i);
    s[0]=c0; s[1]=c1^__builtin_bswap32(count*(j-1)+i); s[2]=q[0]; s[3]=q[1];
    run((u32)SCRATCH,16,nr,0);
    c0=s[0];c1=s[1];q[0]=s[2];q[1]=s[3];
  }
  a[0]=c0;a[1]=c1;
}
