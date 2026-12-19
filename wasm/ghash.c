#include "layout.h"
#ifndef GHASH_KEY_EXPORT
#define GHASH_KEY_EXPORT "k"
#endif
#include "ghash-key.h"

// Each call pads its final block independently, as GCM requires for AAD/data.
EXPORT("u") void update(u32 p, u32 n) {
  u64 hi = HASH[0], lo = HASH[1];
  // Only private, block-aligned input is passed here, with a reserved tail.
  // Pad once so complete blocks need no per-block length branch.
  if (n & 15) {
    u8 *last = (u8 *)(p + (n & ~15u));
    for (u32 j = n & 15; j < 16; j++) last[j] = 0;
  }
  for (u32 pos = 0; pos < n; pos += 16) {
    u8 *q = (u8 *)(p + pos);
    hi ^= *(u64 *)q; lo ^= *(u64 *)(q+8);
    u64 a = 0, b = 0;
    for (u32 j = 0; j < 8; j++) {
      u32 x = (hi >> (8*j)) & 255, y = (lo >> (8*j)) & 255;
      a ^= GH[512*j + 2*x] ^ GH[512*(j+8) + 2*y];
      b ^= GH[512*j + 2*x+1] ^ GH[512*(j+8) + 2*y+1];
    }
    hi = a; lo = b;
  }
  HASH[0] = hi; HASH[1] = lo;
}
