#include "layout.h"

#ifndef CRYPTO4K_CCM
// The data segment begins at address zero. No linker-reserved prefix or C stack.
static const u8 box[256] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

EXPORT("t") void tables(void) {
  for (u32 i = 0; i < 256; i++) {
    u32 s = box[i], d = xt(s), v = d | (s << 8) | (s << 16) | ((d ^ s) << 24);
    S[i] = s;
    IS[s] = i;
    TE[i] = v;
    TE[256 + i] = rot(v, 8);
    TE[512 + i] = rot(v, 16);
    TE[768 + i] = rot(v, 24);
  }
}

EXPORT("k") void key(u32 nk) {
  u32 rc = 1;
  for (u32 i = nk; i < 4 * (nk + 7); i++) {
    u32 t = EK[i - 1];
    if (i % nk == 0) { t = sub(rot(t, 24)) ^ rc; rc = xt(rc); }
    else if (nk == 8 && i % nk == 4) t = sub(t);
    EK[i] = EK[i - nk] ^ t;
  }
}
#endif

#define WORD(x,shift,base) (*(u32 *)(base + (((x) >> (shift)) & 1020)))
#define ROUND(a,b,c,d) (WORD((a)<<2,0,512) ^ WORD(b,6,1536) ^ WORD(c,14,2560) ^ WORD(d,22,3584))
#define LAST(a,b,c,d) (S[(a)&255] | (S[((b)>>8)&255]<<8) | (S[((c)>>16)&255]<<16) | ((u32)S[(d)>>24]<<24))
#define STEP(r) do { \
  u32 x = ROUND(a,b,c,d) ^ EK[r], y = ROUND(b,c,d,a) ^ EK[(r)+1]; \
  u32 z = ROUND(c,d,a,b) ^ EK[(r)+2], w = ROUND(d,a,b,c) ^ EK[(r)+3]; \
  a = x; b = y; c = z; d = w; \
} while (0)
INLINE u32 mask(u32 bits, u32 start) {
  return bits <= start ? 0 : bits >= start + 32 ? ~0u : (1u << (bits-start))-1;
}

// Only the low counter word changes on the common path. Higher words remain
// in AES byte order, avoiding repeated whole-counter byte swaps.
#ifdef CRYPTO4K_CCM
static void run(u32 p, u32 n, u32 nr, u32 bits) {
#else
EXPORT("r") void run(u32 p, u32 n, u32 nr, u32 bits) {
#endif
  __builtin_assume(nr == 10 || nr == 12 || nr == 14);
  u32 c0 = IV[0], c1 = IV[1], c2 = IV[2], low = __builtin_bswap32(IV[3]);
  u32 m0 = mask(bits,0), m1 = mask(bits,32), m2 = mask(bits,64), m3 = mask(bits,96);
  // Stop each group at a byte carry or a narrower counter wrap.
  u32 group_mask = m0 & 255;
  for (u32 pos = 0; pos < n;) {
    // Only the low counter byte varies in this group. Compute the fixed
    // columns of the first round and their contributions to the second once.
    u32 keyed0 = c0 ^ EK[0], keyed1 = c1 ^ EK[1], keyed2 = c2 ^ EK[2];
    u32 keyed3 = __builtin_bswap32(low) ^ EK[3];
    u32 first = WORD(keyed0 << 2, 0, 512) ^ WORD(keyed1, 6, 1536) ^ WORD(keyed2, 14, 2560) ^ EK[4];
    u32 column1 = ROUND(keyed1, keyed2, keyed3, keyed0) ^ EK[5];
    u32 column2 = ROUND(keyed2, keyed3, keyed0, keyed1) ^ EK[6];
    u32 column3 = ROUND(keyed3, keyed0, keyed1, keyed2) ^ EK[7];
    u32 t0 = WORD(column1, 6, 1536) ^ WORD(column2, 14, 2560) ^ WORD(column3, 22, 3584) ^ EK[8];
    u32 t1 = WORD(column1 << 2, 0, 512) ^ WORD(column2, 6, 1536) ^ WORD(column3, 14, 2560) ^ EK[9];
    u32 t2 = WORD(column2 << 2, 0, 512) ^ WORD(column3, 6, 1536) ^ WORD(column1, 22, 3584) ^ EK[10];
    u32 t3 = WORD(column3 << 2, 0, 512) ^ WORD(column1, 14, 2560) ^ WORD(column2, 22, 3584) ^ EK[11];

    u32 blocks = group_mask + 1 - (low & group_mask);
    u32 end = pos + blocks * 16;
    if (end > n) end = n;
    do {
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
      pos += 16;
      low++;
    } while (pos < end);
    if (pos >= n) break;
    if (!(low & m0)) {
      // Restore the prefix after a narrow counter wraps. For 32 bits this is 0.
      low -= m0 + 1;
      if (m1) {
        u32 v = __builtin_bswap32(c2);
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
  }
}
