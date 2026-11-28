#include "layout.h"

// Position-specific byte tables: 64 KiB per key, no per-message setup.
EXPORT("k") void key(void) {
  u64 hi = __builtin_bswap64(H[0]), lo = __builtin_bswap64(H[1]);
  for (u32 w = 0; w < 16; w++) {
    u64 *t = GH + w * 512;
    t[0] = 0; t[1] = 0;
    for (u32 b = 128; b; b >>= 1) {
      t[2*b] = __builtin_bswap64(hi); t[2*b+1] = __builtin_bswap64(lo);
      u64 carry = lo & 1;
      lo = (lo >> 1) | (hi << 63);
      hi = (hi >> 1) ^ ((0 - carry) & 0xe100000000000000ULL);
      for (u32 j = 2*b; j < 256; j += 2*b) {
        t[2*(j+b)] = t[2*j] ^ t[2*b];
        t[2*(j+b)+1] = t[2*j+1] ^ t[2*b+1];
      }
    }
  }
}

// Each call pads its final block independently, as GCM requires for AAD/data.
EXPORT("u") void update(u32 p, u32 n) {
  u64 hi = HASH[0], lo = HASH[1];
  for (u32 pos = 0; pos < n; pos += 16) {
    u8 *q = (u8 *)(p + pos);
    if (n - pos >= 16) {
      hi ^= *(u64 *)q; lo ^= *(u64 *)(q+8);
    } else {
      for (u32 j = 0; j < n - pos; j++) {
        if (j < 8) hi ^= (u64)q[j] << (8*j);
        else lo ^= (u64)q[j] << (8*(j-8));
      }
    }
    u64 a = 0, b = 0;
    for (u32 j = 0; j < 16; j++) {
      u32 k = (j < 8 ? hi >> (8*j) : lo >> (8*(j-8))) & 255;
      a ^= GH[512*j + 2*k]; b ^= GH[512*j + 2*k+1];
    }
    hi = a; lo = b;
  }
  HASH[0] = hi; HASH[1] = lo;
}
