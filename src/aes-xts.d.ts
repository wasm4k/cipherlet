import { AESBackend } from './aes.js';
import { WasmBinary, WasmInstances } from './prepare.js';

/** XTS reuses existing AES modules. Package artifacts are audited to at most 4096 bytes. */
export interface AESXTSModules {
  /** AES forward rounds, table generation and key setup. */
  aes: WasmBinary;
  /** AES inverse rounds and inverse key setup. */
  inverse: WasmBinary;
  /**
   * Optional forward-simd.wasm for XTS encryption with integrated whitening; validates once during setup.
   * Encrypts complete eight-block batches in bodies of at least 256 bytes.
   * Invalid or unsupported bytes select scalar AES. Caller-modified or oversized
   * binaries are unsupported and have undefined behavior.
   */
  forwardSimd?: WasmBinary;
  /**
   * Optional inverse-simd.wasm shared with CBC, with final XTS whitening; validates once during setup.
   * Invalid or unsupported bytes select scalar AES. Caller-modified or oversized
   * binaries are unsupported and have undefined behavior.
   * Decrypts complete eight-block batches in bodies of at least 256 bytes.
   */
  inverseSimd?: WasmBinary;
}
/** Options used during explicit, synchronous XTS setup. */
export interface AESXTSOptions {
  /** Explicitly imported aesJS or aesWasm backend. */
  backend: AESBackend;
  /** Maximum bytes per storage data unit: 16..16777216, default 65536. Memory stays fixed at 64 KiB. */
  capacity?: number;
  /** Caller-loaded scalar AES modules and optional forward/inverse accelerators. */
  modules?: AESXTSModules;
  /** Exact caller-owned Wasm instances on one page. Memory ownership is the caller's responsibility. */
  instances?: WasmInstances<AESXTSModules>;
}
/**
 * AES-XTS for storage data units with ciphertext stealing. Provides no authentication.
 * Supports 128- or 256-bit AES keys in distinct data/tweak pairs. All calls are synchronous,
 * use fixed storage, support arbitrary external overlap and preserve output suffixes.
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
  /** Erase both keys and disable calls. Safe to repeat. */
  destroy(): void;
}
/**
 * Copy a 32- or 64-byte key (data key followed by a distinct tweak key) and prepare AES-XTS.
 * Uses one 64 KiB page, supplied or allocated at setup. Equal key halves are rejected.
 */
export function createAESXTS(key: Uint8Array, options: AESXTSOptions): AESXTS;
