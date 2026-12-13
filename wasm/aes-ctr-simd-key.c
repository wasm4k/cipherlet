// SPDX-License-Identifier: Apache-2.0
// Adapted from the SIMD round-key setup in wasm/ctr-simd.c.
#include "layout.h"
#include <wasm_simd128.h>

// Expand one AES round key into eight bitplanes for the fused CTR kernel.
EXPORT("v") __attribute__((minsize)) void vector_key(u32 rounds) {
  for (u32 round = 0; round <= rounds; round++) {
    v128_t key = wasm_v128_load(EK + 4 * round);
    for (u32 bit = 0; bit < 8; bit++) {
      v128_t mask = wasm_i8x16_splat(1u << bit);
      wasm_v128_store(BK + 128 * round + 16 * bit,
                      wasm_i8x16_eq(wasm_v128_and(key, mask), mask));
    }
  }
}
