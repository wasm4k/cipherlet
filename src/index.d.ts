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

/** Independently capped, freestanding ChaCha20/Poly1305 binary. */
export interface ChaCha20Modules {
  /** Combined scalar ChaCha20 and Poly1305 module; at most 4096 bytes. */
  chacha: Uint8Array;
  /**
   * Optional chacha-simd.wasm stream accelerator; scalar chacha remains required.
   * Validated once at setup; unsupported/invalid bytes select scalar Wasm.
   * Modules above 4096 bytes are rejected. Inputs below 4096 bytes use scalar.
   */
  chachaSimd?: Uint8Array;
}

/** Options evaluated only during explicit synchronous setup. */
export interface ChaCha20Options {
  /** Auto selects supplied Wasm when available, otherwise handwritten ES5. Default: auto. */
  backend?: 'auto' | 'wasm' | 'js';
  /** Maximum plaintext/stream bytes; minimum 16, default 65536. Tags have separate reserved space. */
  capacity?: number;
  /** Module bytes loaded by the caller before setup. */
  modules?: ChaCha20Modules;
}

/**
 * Reusable IETF ChaCha20 context with RFC 8439 ChaCha20-Poly1305 AEAD.
 * All calls are synchronous with no buffer/view allocations. Uint8Array inputs
 * may overlap outputs arbitrarily; output suffixes are untouched.
 * Nonces are always 12 bytes. The caller must ensure nonce uniqueness per key.
 * Do not reuse a key/nonce between raw xor and AEAD operations.
 */
export interface ChaCha20 {
  /** Selected execution backend. */
  readonly backend: 'wasm' | 'js';
  /** Whether a supported SIMD accelerator was selected. False for JS. */
  readonly simd: boolean;
  /** Maximum plaintext/stream bytes accepted per call. */
  readonly capacity: number;
  /**
   * Raw stream encryption/decryption; provides no authentication.
   * Counter defaults to 0 and must be an unsigned 32-bit integer.
   * Rejects messages that would overflow that counter. Output needs input.length bytes.
   * Returns bytes written; input and nonce are unchanged unless aliased by output.
   */
  xor(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, counter?: number): number;
  /**
   * Encrypt and append a 16-byte Poly1305 tag. AAD defaults to empty.
   * Output needs input.length + 16 bytes. Returns ciphertext plus tag length.
   * Use a unique nonce for each message under this key.
   */
  encrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array): number;
  /**
   * Authenticate before decrypting ciphertext with an appended 16-byte tag.
   * Returns plaintext length, or -1 on failure with output untouched.
   * Output needs input.length - 16 bytes. Nonce and AAD must match encryption.
   */
  decrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array): number;
  /** Erase all context memory and permanently disable operations. Safe to repeat. */
  destroy(): void;
}

/**
 * Copy a 32-byte key and prepare synchronous ChaCha20/Poly1305 operations.
 * Allocates fixed memory only during setup. No I/O or implicit initialization.
 */
export function createChaCha20(key: Uint8Array, options?: ChaCha20Options): ChaCha20;

/**
 * Reusable XChaCha20 context with XChaCha20-Poly1305 AEAD and 24-byte nonces.
 * Uses the existing ChaCha modules and scalar/SIMD selection. Calls are synchronous,
 * allocate no buffers/views, support arbitrary input/output overlap, and preserve output suffixes.
 * The caller must ensure nonce uniqueness per key; never reuse a key/nonce across xor and AEAD.
 */
export interface XChaCha20 {
  /** Selected execution backend. */
  readonly backend: 'wasm' | 'js';
  /** Whether the optional SIMD stream accelerator was selected. False for JS. */
  readonly simd: boolean;
  /** Maximum plaintext/stream bytes accepted per call. */
  readonly capacity: number;
  /**
   * Raw XChaCha20 encryption/decryption with a 24-byte nonce; no authentication.
   * Counter defaults to 0. This API accepts only unsigned 32-bit counters and rejects wrap.
   * Output needs input.length bytes. Returns bytes written.
   */
  xor(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, counter?: number): number;
  /**
   * Encrypt with a unique 24-byte nonce and append the 16-byte Poly1305 tag.
   * AAD defaults to empty. Output needs input.length + 16 bytes. Returns bytes written.
   */
  encrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array): number;
  /**
   * Authenticate before decrypting ciphertext with its appended 16-byte tag.
   * Nonce is 24 bytes; nonce and AAD must match encryption. Output needs input.length - 16 bytes.
   * Returns plaintext length, or -1 on failure with output untouched.
   */
  decrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array): number;
  /** Erase the original key, derived key and all context memory; permanently disable calls. Safe to repeat. */
  destroy(): void;
}

/**
 * Copy a 32-byte key and prepare XChaCha20/Poly1305 with 24-byte nonces.
 * Uses ChaCha20Options and the same binaries. Allocates only during explicit synchronous setup.
 */
export function createXChaCha20(key: Uint8Array, options?: ChaCha20Options): XChaCha20;
