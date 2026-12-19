// Manual SIMD: table entries and the accumulator are full 128-bit values.
// Lane masking follows StringZilla's padded-block approach; see NOTICE.
EXPORT("u") void update(u32 p, u32 n) {
  v128_t state = wasm_v128_load(HASH);
  for (u32 pos = 0; pos < n; pos += 16) {
    u8 *q = (u8 *)(p+pos);
    // The private input window reserves room for a complete final block.
    v128_t block = wasm_v128_load(q);
    if (n-pos < 16) {
      v128_t lanes = wasm_i8x16_const(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15);
      block = wasm_v128_and(block,wasm_u8x16_lt(lanes,wasm_i8x16_splat(n-pos)));
    }
    state = wasm_v128_xor(state,block);
    // Lane immediates avoid extracting and shifting two scalar 64-bit words.
#define ENTRY(i) wasm_v128_load(GH+512*(i)+2*wasm_u8x16_extract_lane(state,i))
    v128_t sum = ENTRY(0);
#define ABSORB(i) sum = wasm_v128_xor(sum,ENTRY(i))
    ABSORB(1); ABSORB(2); ABSORB(3); ABSORB(4); ABSORB(5);
    ABSORB(6); ABSORB(7); ABSORB(8); ABSORB(9); ABSORB(10);
    ABSORB(11); ABSORB(12); ABSORB(13); ABSORB(14); ABSORB(15);
#undef ABSORB
#undef ENTRY
    state = sum;
  }
  wasm_v128_store(HASH,state);
}
