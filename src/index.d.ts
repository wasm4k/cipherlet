declare const preparedModuleBrand: unique symbol;

/** Opaque compiled code, created by prepareModules; contains no context memory or keys. */
export interface PreparedWasmModule {
  /** Checked size of the original binary, at most 4096 bytes. */
  readonly byteLength: number;
  readonly [preparedModuleBrand]: true;
}

/** Raw Wasm bytes or code synchronously compiled by prepareModules. */
export type WasmBinary = Uint8Array | PreparedWasmModule;

/** Preserve module names and optional entries while replacing bytes with compiled code. */
export type PreparedModules<T> = {
  readonly [K in keyof T]: T[K] extends WasmBinary ? PreparedWasmModule : PreparedWasmModule | undefined;
};

/**
 * Compile each supplied binary once for reuse by any number of independent contexts.
 * Checks the 4096-byte cap and optional SIMD support synchronously. Source bytes may
 * subsequently be released or changed. Does not retain keys, instances or memory.
 * Requires WebAssembly; unsupported optional SIMD entries retain scalar fallback.
 */
export function prepareModules<T extends { [K in keyof T]: WasmBinary | undefined }>(modules: T): PreparedModules<T>;

/** Independently capped, freestanding Wasm binaries. Each must be at most 4096 bytes. */
export interface AESModules {
  /** AES key setup, block encryption and CBC encryption module. */
  aes: WasmBinary;
  /** Inverse AES and CBC decryption module. */
  inverse: WasmBinary;
  /** CTR module, also used by GCM. */
  ctr: WasmBinary;
  /**
   * Optional SIMD CTR/GCM and GHASH accelerator (ctr-simd.wasm); scalar AES binaries remain required; GHASH is required when GCM is enabled.
   * Validated once during setup. Unsupported or invalid accelerator bytes select scalar Wasm;
   * binaries larger than 4096 bytes are rejected. Small inputs and unusual counters use scalar.
   */
  ctrSimd?: WasmBinary;
  /**
   * Optional SIMD CBC decryption accelerator (inverse-simd.wasm).
   * Independent of ctrSimd; scalar AES binaries remain required; GHASH is required when GCM is enabled. Setup validates it once.
   * Unsupported or invalid bytes select scalar Wasm; sizes above 4096 bytes are rejected.
   * Ciphertexts below 256 bytes and incomplete batches use scalar inverse AES.
   */
  inverseSimd?: WasmBinary;
  /** GHASH module using page two; required unless options.gcm is false. */
  ghash?: WasmBinary;
}

/** Options used only during explicit, synchronous context creation. */
export interface AESOptions {
  /** Auto uses Wasm when modules and WebAssembly are available; otherwise handwritten JS. Default: auto. */
  backend?: 'auto' | 'wasm' | 'js';
  /** Maximum plaintext/CTR length per operation, independent of memory size. Default: 65536. */
  capacity?: number;
  /** Enable GCM and its second memory page. Default: true. False selects one page and GCM methods throw. */
  gcm?: boolean;
  /** Supply the scalar artifacts and optional SIMD bytes; all initialization is synchronous. */
  modules?: AESModules;
}

/**
 * Reusable key context. Calls are synchronous and allocate no data buffers.
 * Bounded copies may create temporary views over existing buffers.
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
  /** Whether GCM is enabled. Enabled contexts use 128 KiB; disabled contexts use 64 KiB. */
  readonly gcm: boolean;
  /** Maximum raw KW/KWP key length: min(capacity, 53240). Wrapping uses bounded private storage. */
  readonly wrapCapacity: number;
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
   * Requires GCM enabled. IV must be nonempty; 12 bytes recommended. AAD defaults to empty.
   * tagLength is 32, 64, 96, 104, 112, 120, or 128 bits (default 128).
   * Output needs plaintext length plus tag bytes; use a unique IV for every encryption with this key.
   */
  gcmEncrypt(iv: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array, tagLength?: number): number;
  /**
   * Authenticate then decrypt GCM ciphertext with appended tag. Return plaintext length or -1.
   * On authentication failure output is untouched. Output needs input.length - tagLength/8 bytes.
   * Requires GCM enabled. IV, AAD and tagLength must match encryption; tag lengths match gcmEncrypt.
   */
  gcmDecrypt(iv: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array, tagLength?: number): number;
  /**
   * RFC 3394 key wrapping. Input is at least 16 bytes and a multiple of 8, at most wrapCapacity.
   * Output needs input.length + 8 bytes. Returns wrapped length. Supports arbitrary overlap.
   */
  kwWrap(input: Uint8Array, output: Uint8Array): number;
  /**
   * RFC 3394 unwrapping. Input is 24..53248 bytes and a multiple of 8; unwrapped key must fit capacity.
   * Output needs input.length - 8 bytes. Returns key length, or -1 with output untouched on integrity failure.
   */
  kwUnwrap(input: Uint8Array, output: Uint8Array): number;
  /**
   * RFC 5649 padded key wrapping. Input is nonempty and at most wrapCapacity.
   * Output needs ceil(input.length/8)*8 + 8 bytes. Returns wrapped length.
   */
  kwpWrap(input: Uint8Array, output: Uint8Array): number;
  /**
   * RFC 5649 unwrapping, including integrity, length and zero-padding checks.
   * Input is 16..53248 bytes and a multiple of 8; unwrapped key must fit capacity. Output needs input.length - 8 bytes.
   * Returns unpadded key length, or -1 with output untouched on integrity failure.
   */
  kwpUnwrap(input: Uint8Array, output: Uint8Array): number;
  /**
   * AES-CCM with an appended tag. Nonce is 7..13 bytes; use a unique nonce for each message.
   * tagLength is 32,48,64,80,96,112,128 bits (default 128); AAD defaults to empty.
   * Input must fit capacity and be shorter than 2^(8*(15-nonce.length)) bytes.
   * Output needs input.length + tagLength/8 bytes. Returns ciphertext plus tag length.
   */
  ccmEncrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array, tagLength?: number): number;
  /**
   * AES-CCM decrypts into output while computing the authentication tag, using fixed working memory.
   * Nonce, AAD and tagLength must match encryption. Output needs input.length - tagLength/8 bytes.
   * Returns authenticated plaintext length. Use output only after this call succeeds.
   * @throws {Error} On authentication failure or a truncated tag. Discard output; it may contain unauthenticated plaintext.
   */
  ccmDecrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array, tagLength?: number): number;
  /** Zero all context memory and permanently disable cipher calls. Safe to call repeatedly. */
  destroy(): void;
}

/**
 * Explicitly prepare an AES-128/192/256 key using a 16/24/32-byte Uint8Array.
 * Copies the key, allocates one page (gcm:false) or two pages, builds tables and initializes synchronously.
 * Messages larger than the private window use bounded chunks and temporary views, with no new data buffers.
 * There is no automatic I/O, asynchronous initialization, worker, pool or implicit crypto setup.
 */
export function createAES(key: Uint8Array, options?: AESOptions): AES;

/** Independently capped, freestanding ChaCha20/Poly1305 binary. */
export interface ChaCha20Modules {
  /** Combined scalar ChaCha20 and Poly1305 module; at most 4096 bytes. */
  chacha: WasmBinary;
  /**
   * Optional chacha-simd.wasm stream accelerator; scalar chacha remains required.
   * Validated once at setup; unsupported/invalid bytes select scalar Wasm.
   * Modules above 4096 bytes are rejected. Inputs below 256 bytes use scalar.
   */
  chachaSimd?: WasmBinary;
}

/** Options evaluated only during explicit synchronous setup. */
export interface ChaCha20Options {
  /** Auto selects supplied Wasm when available, otherwise handwritten ES5. Default: auto. */
  backend?: 'auto' | 'wasm' | 'js';
  /** Logical maximum plaintext/stream bytes; minimum 16, default 65536. Memory stays at one 64 KiB page. */
  capacity?: number;
  /** Module bytes loaded by the caller before setup. */
  modules?: ChaCha20Modules;
}

/**
 * Reusable IETF ChaCha20 context with RFC 8439 ChaCha20-Poly1305 AEAD.
 * All calls are synchronous and allocate no data buffers; temporary views are allowed.
 * Uint8Array inputs may overlap outputs arbitrarily; output suffixes are untouched.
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
 * Allocates one fixed 64 KiB page during setup, independent of capacity. No I/O or implicit initialization.
 */
export function createChaCha20(key: Uint8Array, options?: ChaCha20Options): ChaCha20;

/**
 * Reusable XChaCha20 context with XChaCha20-Poly1305 AEAD and 24-byte nonces.
 * Uses the existing ChaCha modules and scalar/SIMD selection. Calls are synchronous,
 * allocate no data buffers, and may create temporary views.
 * Arbitrary input/output overlap is supported; output suffixes are untouched.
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
 * Uses ChaCha20Options and the same binaries. Synchronous setup allocates one fixed 64 KiB page at any capacity.
 */
export function createXChaCha20(key: Uint8Array, options?: ChaCha20Options): XChaCha20;

/** Freestanding Salsa20/XSalsa20 and Poly1305 module, at most 4096 bytes. */
export interface Salsa20Modules {
  /** Caller-loaded salsa.wasm; no imports except fixed memory. */
  salsa: WasmBinary;
  /**
   * Optional four-block salsa-simd.wasm accelerator, at most 4096 bytes. Scalar salsa remains required.
   * Validated once at setup; unsupported or invalid bytes select scalar. Stream chunks below 256 bytes and tails use scalar.
   */
  salsaSimd?: WasmBinary;
}
/** Options read only during explicit synchronous Salsa setup. */
export interface Salsa20Options {
  /** Auto selects supplied Wasm when available, otherwise handwritten ES5. Default: auto. */
  backend?: 'auto' | 'wasm' | 'js';
  /** Logical maximum plaintext/stream length; minimum 16, default 65536. Memory stays at one 64 KiB page. */
  capacity?: number;
  /** Caller-loaded module bytes. */
  modules?: Salsa20Modules;
}
/**
 * Salsa20/20 with a 32-byte key and 8-byte nonces. Calls are synchronous and allocate no data buffers.
 * Chunked copies may create temporary views.
 * Inputs are raw Uint8Array values. Arbitrary input/output overlap is supported; suffixes are untouched.
 * Ensure nonce uniqueness per key. Raw XOR provides no authentication.
 */
export interface Salsa20 {
  /** Selected execution backend. */
  readonly backend: 'wasm' | 'js';
  /** Whether the optional Salsa SIMD stream accelerator was selected. False for JS. */
  readonly simd: boolean;
  /** Maximum stream bytes per call. */
  readonly capacity: number;
  /**
   * XOR raw Salsa20 into caller output; nonce is 8 bytes. Output needs input.length bytes.
   * The optional counterLow and counterHigh are unsigned 32-bit halves of a 64-bit block counter.
   * Both default to zero; wrap past 2^64 blocks is rejected. Returns bytes written.
   */
  xor(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, counterLow?: number, counterHigh?: number): number;
  /** Erase all fixed memory and permanently disable calls; safe to repeat. */
  destroy(): void;
}
/**
 * XSalsa20 with 24-byte nonces and NaCl/libsodium secretbox compatibility.
 * Calls are synchronous and allocate no data buffers after setup; temporary views are allowed.
 * Input/output may overlap arbitrarily.
 * Nonces must be unique per key; never reuse a key/nonce across xor and secretbox.
 */
export interface XSalsa20 {
  /** Selected execution backend. */
  readonly backend: 'wasm' | 'js';
  /** Whether the optional Salsa SIMD stream accelerator was selected. False for JS. */
  readonly simd: boolean;
  /** Maximum plaintext/stream bytes per call. */
  readonly capacity: number;
  /**
   * Raw XSalsa20 XOR with a 24-byte nonce and optional unsigned low/high counter words.
   * Both words default to zero; 64-bit wrap is rejected. Output needs input.length bytes.
   * Returns bytes written. Provides no authentication.
   */
  xor(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, counterLow?: number, counterHigh?: number): number;
  /**
   * Encrypt secretbox and PREPEND its 16-byte tag. Does not accept AAD.
   * Nonce is 24 bytes; output needs input.length + 16 bytes. Returns bytes written.
   */
  encrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array): number;
  /**
   * Authenticate secretbox, then decrypt. Input is tag followed by ciphertext; nonce is 24 bytes.
   * Output needs input.length - 16 bytes. Returns plaintext length, or -1 with output untouched.
   */
  decrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array): number;
  /** Erase the master key, derived key and all fixed storage; permanently disable calls. Safe to repeat. */
  destroy(): void;
}
/** Copy a 32-byte key and prepare Salsa20/20 in one fixed 64 KiB page, independent of capacity. */
export function createSalsa20(key: Uint8Array, options?: Salsa20Options): Salsa20;
/** Prepare XSalsa20/secretbox synchronously in one fixed 64 KiB page, independent of capacity. */
export function createXSalsa20(key: Uint8Array, options?: Salsa20Options): XSalsa20;

/** XTS reuses existing AES modules; each binary must be at most 4096 bytes. */
export interface AESXTSModules {
  /** AES forward rounds, table generation and key setup. */
  aes: WasmBinary;
  /** AES inverse rounds and inverse key setup. */
  inverse: WasmBinary;
  /**
   * Optional forward-simd.wasm for XTS encryption with integrated whitening; validates once during setup.
   * Encrypts complete eight-block batches in bodies of at least 256 bytes.
   * Invalid or unsupported bytes select scalar AES; sizes above 4096 bytes are rejected.
   */
  forwardSimd?: WasmBinary;
  /**
   * Optional inverse-simd.wasm shared with CBC, with final XTS whitening; validates once during setup.
   * Invalid or unsupported bytes select scalar AES; sizes above 4096 bytes are rejected.
   * Decrypts complete eight-block batches in bodies of at least 256 bytes.
   */
  inverseSimd?: WasmBinary;
}
/** Options used during explicit, synchronous XTS setup. */
export interface AESXTSOptions {
  /** Auto selects supplied Wasm when available, otherwise handwritten ES5. Default: auto. */
  backend?: 'auto' | 'wasm' | 'js';
  /** Maximum bytes per storage data unit: 16..16777216, default 65536. Memory stays fixed at 64 KiB. */
  capacity?: number;
  /** Caller-loaded scalar AES modules and optional forward/inverse accelerators. */
  modules?: AESXTSModules;
}
/**
 * AES-XTS for storage data units with ciphertext stealing. Provides no authentication.
 * Supports 128- or 256-bit AES keys in distinct data/tweak pairs. All calls are synchronous,
 * use fixed private storage, support arbitrary external overlap and preserve output suffixes.
 */
export interface AESXTS {
  /** Selected execution backend. */
  readonly backend: 'wasm' | 'js';
  /** Whether SIMD encryption or decryption was selected; small data units and tails use scalar AES. */
  readonly simd: boolean;
  /** Maximum storage data-unit length, bounded by 16 MiB. */
  readonly capacity: number;
  /**
   * Encrypt 16..capacity bytes, with no padding or expansion. Output needs input.length bytes.
   * Tweak is a raw 16-byte data-unit identifier encoded by the caller. Returns bytes written.
   */
  encrypt(tweak: Uint8Array, input: Uint8Array, output: Uint8Array): number;
  /**
   * Decrypt 16..capacity bytes using the same raw 16-byte tweak. Output needs input.length bytes.
   * Returns bytes written. XTS does not detect tampering or incorrect tweaks.
   */
  decrypt(tweak: Uint8Array, input: Uint8Array, output: Uint8Array): number;
  /** Erase both expanded keys and all fixed storage; permanently disable calls. Safe to repeat. */
  destroy(): void;
}
/**
 * Copy a 32- or 64-byte key (data key followed by a distinct tweak key) and prepare AES-XTS.
 * Allocates one 64 KiB page only during explicit synchronous setup. Equal key halves are rejected.
 */
export function createAESXTS(key: Uint8Array, options?: AESXTSOptions): AESXTS;
