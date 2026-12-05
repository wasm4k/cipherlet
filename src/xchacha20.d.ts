import { ChaCha20Options } from './chacha20.js';
export { ChaCha20Modules, ChaCha20Options } from './chacha20.js';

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
