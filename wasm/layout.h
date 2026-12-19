#ifndef CRYPTO4K_LAYOUT_H
#define CRYPTO4K_LAYOUT_H
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
#define EXPORT(name) __attribute__((export_name(name)))
#define INLINE static __attribute__((always_inline)) inline
#define S ((u8 *)0)
#define IS ((u8 *)256)
#define TE ((u32 *)512)
#define TD ((u32 *)4608)
#define EK ((u32 *)8704)
#define DK ((u32 *)8944)
#define IV ((u32 *)9184)
#define HASH ((u64 *)9200)
#define H ((u64 *)9216)
#define MASK ((u32 *)9232)
#define SCRATCH ((u8 *)9248)
// Page one: tables/keys, mode state, bitplanes, then the in-place payload.
// The 112-byte gap after the AES bitplanes permits aligned SIMD prefixes.
// Page two is reserved exclusively for the position-specific GHASH table.
#define GH ((u64 *)65536)
#define BK ((u8 *)9792)
#define DATA ((u8 *)11824)
INLINE u32 rot(u32 x, u32 n) { return (x << n) | (x >> (32 - n)); }
INLINE u32 xt(u32 x) { return (x << 1) ^ ((x >> 7) * 0x11b); }
INLINE u32 sub(u32 x) {
  return S[x & 255] | (S[(x >> 8) & 255] << 8) |
         (S[(x >> 16) & 255] << 16) | ((u32)S[x >> 24] << 24);
}
// All public offsets are four-byte aligned; byte tails use explicit byte loads.
INLINE u32 load(const u8 *p) { return *(const u32 *)p; }
INLINE void save(u8 *p, u32 x) { *(u32 *)p = x; }
#endif
