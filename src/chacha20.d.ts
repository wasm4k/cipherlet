import { WasmBinary, WasmInstances } from './prepare.js';

declare const backendBrand: unique symbol;

/** Backend from the matching JavaScript or Wasm entry; its callable ABI is private. */
export interface ChaCha20Backend {
  readonly [backendBrand]: true;
}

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
  /** Explicitly imported JavaScript or Wasm backend. No backend is loaded implicitly. */
  backend: ChaCha20Backend;
  /** Logical maximum plaintext/stream bytes; minimum 16, default 65536. Memory stays at one 64 KiB page. */
  capacity?: number;
  /** Module bytes loaded by the caller before setup. */
  modules?: ChaCha20Modules;
  /** Exact Wasm instances on one page. Exclusive by default; mode: 'shared' allows other live keys. */
  instances?: WasmInstances<ChaCha20Modules>;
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
  /** Erase this key's state and disable calls. A shared workspace is wiped if this key is resident. Safe to repeat. */
  destroy(): void;
}

/**
 * Copy a 32-byte key and prepare synchronous ChaCha20/Poly1305 operations.
 * Uses one fixed 64 KiB page, supplied or allocated at setup, independent of capacity. No I/O or implicit initialization.
 */
export function createChaCha20(key: Uint8Array, options: ChaCha20Options): ChaCha20;
