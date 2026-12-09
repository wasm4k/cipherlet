#include "layout.h"

// GHASH shifts toward the next byte in memory. The low bit of each byte
// becomes the high bit of its neighbor; the caller handles the word boundary.
INLINE u64 shift_bytes(u64 word) {
  return ((word >> 1) & 0x7f7f7f7f7f7f7f7fULL) |
         ((word << 15) & 0x8080808080808080ULL);
}

// Position-specific byte tables: 64 KiB per key, no per-message setup.
EXPORT("k") void key(void) {
  u64 hi = H[0], lo = H[1];
  for (u32 w = 0; w < 16; w++) {
    u64 *t = GH + w * 512;
    t[0] = 0; t[1] = 0;
    for (u32 b = 128; b; b >>= 1) {
      u64 basis_hi = hi, basis_lo = lo;
      t[2*b] = basis_hi; t[2*b+1] = basis_lo;
      // Reduction uses bit 0 of the final byte; 0xe1 belongs in the first byte.
      u64 carry = (lo >> 56) & 1;
      lo = shift_bytes(lo) | ((hi >> 49) & 128);
      hi = shift_bytes(hi) ^ ((0 - carry) & 0xe1);
      for (u32 j = 2*b; j < 256; j += 2*b) {
        t[2*(j+b)] = t[2*j] ^ basis_hi;
        t[2*(j+b)+1] = t[2*j+1] ^ basis_lo;
      }
    }
  }
}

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
