// GHASH shifts toward the next byte in memory. The low bit of each byte
// becomes the high bit of its neighbor; the caller handles the word boundary.
INLINE u64 shift_bytes(u64 word) {
  return ((word >> 1) & 0x7f7f7f7f7f7f7f7fULL) |
         ((word << 15) & 0x8080808080808080ULL);
}

// Position-specific byte tables: 64 KiB per key, no per-message setup.
EXPORT(GHASH_KEY_EXPORT) void hash_key(void) {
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
