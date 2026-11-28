/** Independently capped, freestanding Wasm binaries. Each must be at most 4096 bytes. */
export interface AESModules {
  /** AES key setup, block encryption and CBC encryption module. */
  aes: Uint8Array;
  /** Inverse AES and CBC decryption module. */
  inverse: Uint8Array;
  /** CTR module, also used by GCM. */
  ctr: Uint8Array;
  /**
   * Optional SIMD CTR/GCM and GHASH accelerator (ctr-simd.wasm); all scalar binaries remain required.
   * Validated once during setup. Unsupported or invalid accelerator bytes select scalar Wasm;
   * binaries larger than 4096 bytes are rejected. Small inputs and unusual counters use scalar.
   */
  ctrSimd?: Uint8Array;
  /**
   * Optional SIMD CBC decryption accelerator (inverse-simd.wasm).
   * Independent of ctrSimd; all scalar binaries remain required. Setup validates it once.
   * Unsupported or invalid bytes select scalar Wasm; sizes above 4096 bytes are rejected.
   * Ciphertexts below 4096 bytes and incomplete batches use scalar inverse AES.
   */
  inverseSimd?: Uint8Array;
  /** GHASH module sharing the AES context's fixed memory. */
  ghash: Uint8Array;
}

/** Options used only during explicit, synchronous context creation. */
export interface AESOptions {
  /** Auto uses Wasm when modules and WebAssembly are available; otherwise handwritten JS. Default: auto. */
  backend?: 'auto' | 'wasm' | 'js';
  /** Maximum plaintext/CTR length per operation. CBC/GCM overhead has separate reserved space. Default: 65536. */
  capacity?: number;
  /** Supply the four scalar artifacts and optional SIMD bytes; all initialization is synchronous. */
  modules?: AESModules;
}

/**
 * Reusable key context. Calls are synchronous and allocate no buffers or views.
 * Inputs must be Uint8Array values. Inputs are unchanged unless aliased by output.
 * Any overlap between external inputs and outputs is supported; output suffixes are untouched.
 * Nonce uniqueness and CBC IV unpredictability are the caller's responsibility.
 */
export interface AES {
  /** The selected execution backend. */
  readonly backend: 'wasm' | 'js';
  /** Whether a supported SIMD accelerator was selected at setup. False for the JS backend. */
  readonly simd: boolean;
  /** Maximum plaintext/CTR bytes accepted per call. */
  readonly capacity: number;
  /**
   * Encrypt/decrypt CTR into output; return input.length. Counter is 16 bytes.
   * counterBits is 1..128 (default 128); only its rightmost bits wrap.
   * Throws if the message would repeat a counter, lengths are invalid, or capacity is exceeded.
   */
  ctr(counter: Uint8Array, input: Uint8Array, output: Uint8Array, counterBits?: number): number;
  /**
   * Encrypt CBC using a 16-byte IV and PKCS#7 padding. Return padded ciphertext length.
   * Output needs (floor(input.length/16)+1)*16 bytes; input needs at most capacity bytes.
   */
  cbcEncrypt(iv: Uint8Array, input: Uint8Array, output: Uint8Array): number;
  /**
   * Decrypt nonempty CBC ciphertext whose length is divisible by 16.
   * Output needs input.length bytes. Return plaintext length or -1 for invalid padding.
   * Padding failure leaves output unchanged. CBC does not authenticate ciphertext.
   */
  cbcDecrypt(iv: Uint8Array, input: Uint8Array, output: Uint8Array): number;
  /**
   * Encrypt GCM, appending the tag as SubtleCrypto does. Return input.length + tagLength/8.
   * IV must be nonempty; 12 bytes recommended. AAD defaults to empty.
   * tagLength is 32, 64, 96, 104, 112, 120, or 128 bits (default 128).
   * Output needs plaintext length plus tag bytes; use a unique IV for every encryption with this key.
   */
  gcmEncrypt(iv: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array, tagLength?: number): number;
  /**
   * Authenticate then decrypt GCM ciphertext with appended tag. Return plaintext length or -1.
   * On authentication failure output is untouched. Output needs input.length - tagLength/8 bytes.
   * IV, AAD and tagLength must match encryption; supported tag lengths match gcmEncrypt.
   */
  gcmDecrypt(iv: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array, tagLength?: number): number;
  /** Zero all context memory and permanently disable cipher calls. Safe to call repeatedly. */
  destroy(): void;
}

/**
 * Explicitly prepare an AES-128/192/256 key using a 16/24/32-byte Uint8Array.
 * Copies the key, allocates fixed memory, builds tables and synchronously initializes the selected backend.
 * There is no automatic I/O, asynchronous initialization, worker, pool or implicit crypto setup.
 */
export function createAES(key: Uint8Array, options?: AESOptions): AES;
