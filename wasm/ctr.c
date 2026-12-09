#include "layout.h"

#define WORD(x,shift,base) (*(u32 *)(base + (((x) >> (shift)) & 1020)))
#define ROUND(a,b,c,d) (WORD((a)<<2,0,512) ^ WORD(b,6,1536) ^ WORD(c,14,2560) ^ WORD(d,22,3584))
#define LAST(a,b,c,d) (S[(a)&255] | (S[((b)>>8)&255]<<8) | (S[((c)>>16)&255]<<16) | ((u32)S[(d)>>24]<<24))
#define STEP(r) do { \
  u32 x = ROUND(a,b,c,d) ^ EK[r], y = ROUND(b,c,d,a) ^ EK[(r)+1]; \
  u32 z = ROUND(c,d,a,b) ^ EK[(r)+2], w = ROUND(d,a,b,c) ^ EK[(r)+3]; \
  a = x; b = y; c = z; d = w; \
} while (0)
// Only the final counter byte changes within each group of 256 blocks.
// Cache the other three first-round columns and their second-round lookups.
#define CACHE_SECOND() do { \
  u32 keyed0 = c0 ^ EK[0], keyecolumn3 = c1 ^ EK[1], keyed2 = c2 ^ EK[2]; \
  u32 keyed3 = __builtin_bswap32(low) ^ EK[3]; \
  first = WORD(keyed0<<2,0,512) ^ WORD(keyecolumn3,6,1536) ^ WORD(keyed2,14,2560) ^ EK[4]; \
  u32 column1 = ROUND(keyecolumn3,keyed2,keyed3,keyed0) ^ EK[5]; \
  u32 column2 = ROUND(keyed2,keyed3,keyed0,keyecolumn3) ^ EK[6]; \
  u32 column3 = ROUND(keyed3,keyed0,keyecolumn3,keyed2) ^ EK[7]; \
  t0 = WORD(column1,6,1536) ^ WORD(column2,14,2560) ^ WORD(column3,22,3584) ^ EK[8]; \
  t1 = WORD(column1<<2,0,512) ^ WORD(column2,6,1536) ^ WORD(column3,14,2560) ^ EK[9]; \
  t2 = WORD(column2<<2,0,512) ^ WORD(column3,6,1536) ^ WORD(column1,22,3584) ^ EK[10]; \
  t3 = WORD(column3<<2,0,512) ^ WORD(column1,14,2560) ^ WORD(column2,22,3584) ^ EK[11]; \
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
  u32 first, t0, t1, t2, t3;
  CACHE_SECOND();
  for (u32 pos = 0; pos < n; pos += 16) {
    u32 v = __builtin_bswap32(low) ^ EK[3];
    v = first ^ WORD(v,22,3584);
    u32 a = t0 ^ WORD(v<<2,0,512), b = t1 ^ WORD(v,22,3584);
    u32 c = t2 ^ WORD(v,14,2560), d = t3 ^ WORD(v,6,1536);
    STEP(12);
    for (u32 r = 16; r < 4 * nr; r += 8) { STEP(r); STEP(r+4); }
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
      }
    }
    // A byte carry changes the cached columns, including after counter-field wrap.
    if (!(low & 255)) CACHE_SECOND();
  }
}
