// GCM uses the same eight-block counter engine as exact CTR. A compact
// scalar AES loop also handles H, J0 and counters at the edges of a batch.
#define CRYPTO4K_GCM
#define CRYPTO4K_GCM_FUSED
#include "aes-ctr-simd.c"
#define GHASH_KEY_EXPORT "h"
#include "ghash-key.h"
#include "ghash-simd.h"

static __attribute__((noinline)) void scalar_edge(u32 p, u32 n, u32 nr, u32 low, const u32 *iv) {
  u32 k0 = iv[0] ^ EK[0], k1 = iv[1] ^ EK[1], k2 = iv[2] ^ EK[2];
  if (p == (u32)iv) wasm_v128_store((u8 *)p, wasm_i32x4_splat(0));
  for (u32 pos = 0; pos < n; pos += 16, low++) {
    u32 a = k0, b = k1, c = k2, d = __builtin_bswap32(low) ^ EK[3];
    for (u32 r = 4; r < 4 * nr; r += 4) STEP(r);
    u8 *q = (u8 *)(p + pos);
    save(q, load(q) ^ LAST(a,b,c,d) ^ EK[4*nr]);
    save(q+4, load(q+4) ^ LAST(b,c,d,a) ^ EK[4*nr+1]);
    save(q+8, load(q+8) ^ LAST(c,d,a,b) ^ EK[4*nr+2]);
    save(q+12, load(q+12) ^ LAST(d,a,b,c) ^ EK[4*nr+3]);
  }
}

static void counter(u32 p, u32 n, u32 nr) {
  u32 low = __builtin_bswap32(IV[3]);
  u32 first = ((8 - (low & 7)) & 7) * 16;
  if (first > n) first = n;
  if (first >= 64) {
    u32 lane = low & 7;
    // Run the aligned eight-counter batch just before the data window. Its
    // final counters land on the unaligned prefix without copying the input.
    vector_run(p - lane * 16, 128, nr, low - lane);
  } else if (first) scalar_edge(p, first, nr, low, IV);
  low += first >> 4;
  u32 remain = n - first, body = remain & ~127u;
  if (body) {
    vector_run(p + first, body, nr, low);
    low += body / 16;
  }
  if (remain > body) scalar_edge(p + first + body, remain - body, nr, low, IV);
}

EXPORT("r") void run(u32 p, u32 n, u32 nr, u32 mode) {
  if (mode == 1) { counter(p, n, nr); return; }
  scalar_edge(p, 16, nr, __builtin_bswap32(((u32 *)p)[3]), (u32 *)p);
  if (mode == 2) update((u32)SCRATCH, 16);
}

EXPORT("g") void encrypt(u32 p, u32 n, u32 nr) {
  counter(p, n, nr);
  update(p, n);
}

EXPORT("d") void decrypt(u32 p, u32 n, u32 nr) {
  update(p, n);
  counter(p, n, nr);
}
