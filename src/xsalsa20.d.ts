import { Salsa20Options } from './salsa20.js';
export { Salsa20Modules, Salsa20Options } from './salsa20.js';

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
  /** Erase this key's state and disable calls. A shared workspace is wiped if this key is resident. Safe to repeat. */
  destroy(): void;
}
/** Prepare XSalsa20/secretbox synchronously in one fixed 64 KiB page, independent of capacity. */
export function createXSalsa20(key: Uint8Array, options: Salsa20Options): XSalsa20;
