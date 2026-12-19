// One prepared XTS direction per module. The tweak continues across windows;
// the last full block and a partial block always arrive together.
#include "layout.h"
#define TWEAK_KEY ((u32 *)9280)
#ifdef __wasm_simd128__
#undef EXPORT
#define EXPORT(name) static __attribute__((unused))
#ifdef XTS_DECRYPT
#define CRYPTO4K_XTS_DECRYPT
#include "inverse-simd.c"
#undef CRYPTO4K_XTS_DECRYPT
#else
#include "forward-simd.c"
#endif
#undef EXPORT
#define EXPORT(name) __attribute__((export_name(name)))
#endif

// Inverse ShiftRows becomes forward ShiftRows in reversed column order.
// Setup stores the inverse data schedule in the same order.
static __attribute__((noinline)) void block(u32 *p, const u32 *keys, u32 nr) {
#ifdef XTS_DECRYPT
  u32 inverse = keys == DK;
  const u32 *table = inverse ? TD : TE;
  const u8 *box = inverse ? IS : S;
  u32 j = inverse ? 3 : 1;
#else
  const u32 *table = TE;
  const u8 *box = S;
  u32 j = 1;
#endif
  u32 a = p[0] ^ keys[0], b = p[j] ^ keys[1];
  u32 c = p[2] ^ keys[2], d = p[4 - j] ^ keys[3];
#define COLUMN(a,b,c,d) (table[(a) & 255] ^ table[256 + (((b) >> 8) & 255)] ^ \
                          table[512 + (((c) >> 16) & 255)] ^ table[768 + ((d) >> 24)])
  for (u32 r = 4; r < 4 * nr; r += 4) {
    u32 x = COLUMN(a,b,c,d) ^ keys[r], y = COLUMN(b,c,d,a) ^ keys[r+1];
    u32 z = COLUMN(c,d,a,b) ^ keys[r+2], w = COLUMN(d,a,b,c) ^ keys[r+3];
    a = x; b = y; c = z; d = w;
  }
#define FINAL(a,b,c,d) (box[(a) & 255] | (box[((b) >> 8) & 255] << 8) | \
                         (box[((c) >> 16) & 255] << 16) | ((u32)box[(d) >> 24] << 24))
  p[0] = FINAL(a,b,c,d) ^ keys[4*nr];
  p[j] = FINAL(b,c,d,a) ^ keys[4*nr+1];
  p[2] = FINAL(c,d,a,b) ^ keys[4*nr+2];
  p[4-j] = FINAL(d,a,b,c) ^ keys[4*nr+3];
}

static void advance(void) {
#ifdef __wasm_simd128__
  wasm_v128_store(HASH, next_tweak(wasm_v128_load(HASH)));
#else
  u64 lo = HASH[0], hi = HASH[1];
  HASH[0] = (lo << 1) ^ ((hi >> 63) * 135);
  HASH[1] = (hi << 1) | (lo >> 63);
#endif
}

#ifdef __wasm_simd128__
static void whiten(u8 *p) {
  ((u64 *)p)[0] ^= HASH[0];
  ((u64 *)p)[1] ^= HASH[1];
}

#endif

#ifndef __wasm_simd128__
#undef EXPORT
#define EXPORT(name) static __attribute__((unused))
#ifdef XTS_DECRYPT
#include "inverse.c"
#define DATA_KEY DK
#define DATA_LAST(a,b,c,d) LAST(a,d,c,b)
#else
#include "aes.c"
#define DATA_KEY EK
#define DATA_LAST(a,b,c,d) LAST(a,b,c,d)
#endif
#undef EXPORT
#define EXPORT(name) __attribute__((export_name(name)))

static __attribute__((noinline)) void scalar_blocks(u8 *p, u32 n, u32 nr) {
  u64 lo = HASH[0], hi = HASH[1];
  for (u32 i = 0; i < n; i += 16) {
    u8 *q = p + i;
    u32 a = load(q) ^ DATA_KEY[0] ^ (u32)lo, b = load(q+4) ^ DATA_KEY[1] ^ (u32)(lo >> 32);
    u32 c = load(q+8) ^ DATA_KEY[2] ^ (u32)hi, d = load(q+12) ^ DATA_KEY[3] ^ (u32)(hi >> 32);
    STEP(4);
    for (u32 r = 8; r < 4 * nr; r += 16) {
      STEP(r); STEP(r+4); STEP(r+8); STEP(r+12);
    }
    save(q, DATA_LAST(a,b,c,d) ^ DATA_KEY[4*nr] ^ (u32)lo);
    save(q+4, DATA_LAST(b,c,d,a) ^ DATA_KEY[4*nr+1] ^ (u32)(lo >> 32));
    save(q+8, DATA_LAST(c,d,a,b) ^ DATA_KEY[4*nr+2] ^ (u32)hi);
    save(q+12, DATA_LAST(d,a,b,c) ^ DATA_KEY[4*nr+3] ^ (u32)(hi >> 32));
    u64 next = (lo << 1) ^ ((hi >> 63) * 135);
    hi = (hi << 1) | (lo >> 63);
    lo = next;
  }
  HASH[0] = lo; HASH[1] = hi;
}
#endif

static __attribute__((noinline)) void one(u8 *p, u32 nr) {
#ifdef __wasm_simd128__
  whiten(p);
#ifdef XTS_DECRYPT
  block((u32 *)p, DK, nr);
#else
  block((u32 *)p, EK, nr);
#endif
  whiten(p);
#else
  u64 lo = HASH[0], hi = HASH[1];
  scalar_blocks(p, 16, nr);
  HASH[0] = lo; HASH[1] = hi;
#endif
}

#ifdef XTS_DECRYPT
#ifdef __wasm_simd128__
EXPORT("y")
#else
EXPORT("z")
#endif
#elif defined(__wasm_simd128__)
EXPORT("x")
#else
EXPORT("s")
#endif
void transform(u32 n, u32 nr, u32 first) {
  if (first) block((u32 *)HASH, TWEAK_KEY, nr);
  u8 *p = DATA;
#ifdef __wasm_simd128__
#ifndef XTS_DECRYPT
  if (!(n & 127u)) {
    run((u32)p, n, nr);
    return;
  }
#endif
  u32 tail = n & 15, body = n - tail - (tail ? 16 : 0);
  u32 bulk = body & ~127u;
  if (bulk) {
#ifdef XTS_DECRYPT
    run((u32)p, bulk, nr, 3);
#else
    run((u32)p, bulk, nr);
#endif
    p += bulk;
    body -= bulk;
  }
  for (; body; body -= 16, p += 16) {
    one(p, nr);
    advance();
  }
#else
  u32 tail = n & 15;
  if (!tail) {
    scalar_blocks(p, n, nr);
    return;
  }
  u32 body = n - tail - 16;
  scalar_blocks(p, body, nr);
  p += body;
#endif
  if (!tail) return;
#ifdef XTS_DECRYPT
  u64 lo = HASH[0], hi = HASH[1];
  advance();
#endif
  one(p, nr);
  for (u32 i = 0; i < tail; i++) {
    u8 t = p[i]; p[i] = p[i + 16]; p[i + 16] = t;
  }
#ifdef XTS_DECRYPT
  HASH[0] = lo; HASH[1] = hi;
#else
  advance();
#endif
  one(p, nr);
}
