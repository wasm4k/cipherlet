import { WasmBinary, WasmInstances } from './prepare.js';

declare const backendBrand: unique symbol;

/** Backend supplied by this release's matching JavaScript or Wasm entry; its internal ABI is private. */
export interface AESBackend {
  readonly [backendBrand]: true;
}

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
  /** Explicitly imported JavaScript or Wasm backend. No backend is loaded implicitly. */
  backend: AESBackend;
  /** Maximum plaintext/CTR length per operation, independent of memory size. Default: 65536. */
  capacity?: number;
  /** Enable GCM and its second memory page. Default: true. False selects one page and GCM methods throw. */
  gcm?: boolean;
  /** Supply the scalar artifacts and optional SIMD bytes; all initialization is synchronous. */
  modules?: AESModules;
  /** Exact Wasm instances instead of modules. Exclusive by default; mode: 'shared' allows other live keys. */
  instances?: WasmInstances<AESModules>;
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
   * One-shot AES-CCM decryption writes output while computing the tag, using fixed working memory.
   * Nonce, AAD and tagLength must match encryption. Output needs input.length - tagLength/8 bytes.
   * Returns authenticated plaintext length. Use output only after this call succeeds.
   * Authentication failure does not restore or clear output, including aliased input.
   * @throws {Error} On authentication failure or a truncated tag. Discard output; it may contain unauthenticated plaintext.
   */
  ccmDecrypt(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, aad?: Uint8Array, tagLength?: number): number;
  /** Erase this key's state and disable calls. A shared workspace is wiped if this key is resident. Safe to repeat. */
  destroy(): void;
}

/**
 * Explicitly prepare an AES-128/192/256 key using a 16/24/32-byte Uint8Array.
 * Copies the key and builds tables in one page (gcm:false) or two pages, supplied or allocated at setup.
 * Messages larger than the work window use bounded chunks and temporary views, with no new data buffers.
 * There is no automatic I/O, asynchronous initialization, worker, pool or implicit crypto setup.
 */
export function createAES(key: Uint8Array, options: AESOptions): AES;
