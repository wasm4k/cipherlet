#include "layout.h"

#define WORD(x,shift,base) (*(u32 *)(base + (((x) >> (shift)) & 1020)))
#define ROUND(a,b,c,d) (WORD((a)<<2,0,512) ^ WORD(b,6,1536) ^ WORD(c,14,2560) ^ WORD(d,22,3584))
#define LAST(a,b,c,d) (S[(a)&255] | (S[((b)>>8)&255]<<8) | (S[((c)>>16)&255]<<16) | ((u32)S[(d)>>24]<<24))
#define STEP(r) do { \
  u32 x = ROUND(a,b,c,d) ^ EK[r], y = ROUND(b,c,d,a) ^ EK[(r)+1]; \
  u32 z = ROUND(c,d,a,b) ^ EK[(r)+2], w = ROUND(d,a,b,c) ^ EK[(r)+3]; \
  a = x; b = y; c = z; d = w; \
} while (0)
// Twelve first-round lookups stay fixed until the low counter word carries.
#define CACHE_FIRST() do { \
  u32 a0 = c0 ^ EK[0], b0 = c1 ^ EK[1], c = c2 ^ EK[2]; \
  t0 = WORD(a0<<2,0,512) ^ WORD(b0,6,1536) ^ WORD(c,14,2560) ^ EK[4]; \
  t1 = WORD(b0<<2,0,512) ^ WORD(c,6,1536) ^ WORD(a0,22,3584) ^ EK[5]; \
  t2 = WORD(c<<2,0,512) ^ WORD(a0,14,2560) ^ WORD(b0,22,3584) ^ EK[6]; \
  t3 = WORD(a0,6,1536) ^ WORD(b0,14,2560) ^ WORD(c,22,3584) ^ EK[7]; \
} while (0)
INLINE u32 mask(u32 bits, u32 start) {
  return bits <= start ? 0 : bits >= start + 32 ? ~0u : (1u << (bits-start))-1;
}

// Only the low counter word changes on the common path. Higher words remain
// in AES byte order, avoiding repeated whole-counter byte swaps.
EXPORT("r") void run(u32 p, u32 n, u32 nr, u32 bits) {
  __builtin_assume(nr == 10 || nr == 12 || nr == 14);
  u32 c0 = IV[0], c1 = IV[1], c2 = IV[2], low = __builtin_bswap32(IV[3]);
  u32 m0 = mask(bits,0), m1 = mask(bits,32), m2 = mask(bits,64), m3 = mask(bits,96);
  u32 t0, t1, t2, t3;
  CACHE_FIRST();
  for (u32 pos = 0; pos < n; pos += 16) {
    u32 v = __builtin_bswap32(low) ^ EK[3];
    u32 a = t0 ^ WORD(v,22,3584), b = t1 ^ WORD(v,14,2560);
    u32 c = t2 ^ WORD(v,6,1536), d = t3 ^ WORD(v<<2,0,512);
    u32 r = 8;
    if (nr == 12) { STEP(8); STEP(12); r = 16; }
    for (; r < 4 * nr; r += 16) { STEP(r); STEP(r+4); STEP(r+8); STEP(r+12); }
    u32 x = LAST(a,b,c,d) ^ EK[4*nr], y = LAST(b,c,d,a) ^ EK[4*nr+1];
    u32 z = LAST(c,d,a,b) ^ EK[4*nr+2], w = LAST(d,a,b,c) ^ EK[4*nr+3];
    u8 *q = (u8 *)(p+pos);
    // Private windows reserve a full tail block; only n bytes reach the caller.
    save(q, load(q)^x); save(q+4, load(q+4)^y); save(q+8, load(q+8)^z); save(q+12, load(q+12)^w);
    low++;
    if (!(low & m0)) {
      // Restore the prefix after a narrow counter wraps. For 32 bits this is 0.
      low -= m0 + 1;
      if (m1) {
        v = __builtin_bswap32(c2);
        v = (v & ~m1) | ((v+1) & m1); c2 = __builtin_bswap32(v);
        if (!(v & m1) && m2) {
          v = __builtin_bswap32(c1);
          v = (v & ~m2) | ((v+1) & m2); c1 = __builtin_bswap32(v);
          if (!(v & m2) && m3) {
            v = __builtin_bswap32(c0);
            c0 = __builtin_bswap32((v & ~m3) | ((v+1) & m3));
          }
        }
        CACHE_FIRST();
      }
    }
  }
}
