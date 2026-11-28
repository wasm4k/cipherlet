#include "layout.h"

// Interleave two independent AES blocks to hide table-load latency. All block
// state is in Wasm locals; the final partial pair uses the same round body.
#define ROUND(a,b,c,d) (TE[(a)&255] ^ TE[256+(((b)>>8)&255)] ^ TE[512+(((c)>>16)&255)] ^ TE[768+((d)>>24)])
#define LAST(a,b,c,d) (S[(a)&255] | (S[((b)>>8)&255]<<8) | (S[((c)>>16)&255]<<16) | ((u32)S[(d)>>24]<<24))
#define STEP() do { lo = (lo & ~ml) | ((lo + 1) & ml); if (!(lo & ml)) hi = (hi & ~mh) | ((hi + 1) & mh); } while (0)

EXPORT("r") void run(u32 p, u32 n, u32 nr, u32 bits) {
  __builtin_assume(nr == 10 || nr == 12 || nr == 14);
  u64 lo = __builtin_bswap64(((u64 *)IV)[1]);
  u64 hi = __builtin_bswap64(((u64 *)IV)[0]);
  u64 ml = bits < 64 ? (((u64)1 << bits) - 1) : ~(u64)0;
  u64 mh = bits <= 64 ? 0 : (bits == 128 ? ~(u64)0 : (((u64)1 << (bits - 64)) - 1));
  for (u32 pos = 0; pos < n; pos += 32) {
    u32 a = __builtin_bswap32(hi >> 32) ^ EK[0], b = __builtin_bswap32(hi) ^ EK[1];
    u32 c = __builtin_bswap32(lo >> 32) ^ EK[2], d = __builtin_bswap32(lo) ^ EK[3];
    STEP();
    u32 e = __builtin_bswap32(hi >> 32) ^ EK[0], f = __builtin_bswap32(hi) ^ EK[1];
    u32 g = __builtin_bswap32(lo >> 32) ^ EK[2], h = __builtin_bswap32(lo) ^ EK[3];
    STEP();
    for (u32 r = 4; r < 4 * nr; r += 4) {
      u32 k0 = EK[r], k1 = EK[r+1], k2 = EK[r+2], k3 = EK[r+3];
      u32 x = ROUND(a,b,c,d) ^ k0, y = ROUND(b,c,d,a) ^ k1;
      u32 z = ROUND(c,d,a,b) ^ k2, w = ROUND(d,a,b,c) ^ k3;
      a = x; b = y; c = z; d = w;
      x = ROUND(e,f,g,h) ^ k0; y = ROUND(f,g,h,e) ^ k1;
      z = ROUND(g,h,e,f) ^ k2; w = ROUND(h,e,f,g) ^ k3;
      e = x; f = y; g = z; h = w;
    }
    u32 x = LAST(a,b,c,d) ^ EK[4*nr], y = LAST(b,c,d,a) ^ EK[4*nr+1];
    u32 z = LAST(c,d,a,b) ^ EK[4*nr+2], w = LAST(d,a,b,c) ^ EK[4*nr+3];
    u32 v0 = LAST(e,f,g,h) ^ EK[4*nr], v1 = LAST(f,g,h,e) ^ EK[4*nr+1];
    u32 v2 = LAST(g,h,e,f) ^ EK[4*nr+2], v3 = LAST(h,e,f,g) ^ EK[4*nr+3];
    u8 *q = (u8 *)(p+pos);
    if (n - pos >= 32) {
      save(q, load(q)^x); save(q+4, load(q+4)^y); save(q+8, load(q+8)^z); save(q+12, load(q+12)^w);
      save(q+16, load(q+16)^v0); save(q+20, load(q+20)^v1); save(q+24, load(q+24)^v2); save(q+28, load(q+28)^v3);
    } else {
      for (u32 j = 0; j < n - pos; j++) {
        u32 v = j < 16 ? (j < 4 ? x : j < 8 ? y : j < 12 ? z : w) : (j < 20 ? v0 : j < 24 ? v1 : j < 28 ? v2 : v3);
        q[j] ^= v >> (8*(j&3));
      }
    }
  }
}
