import { WasmBinary, WasmInstances } from './prepare.js';

declare const backendBrand: unique symbol;

/** Backend from the matching JavaScript or Wasm entry; its callable ABI is private. */
export interface Salsa20Backend {
  readonly [backendBrand]: true;
}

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
  /** Explicitly imported JavaScript or Wasm backend. No backend is loaded implicitly. */
  backend: Salsa20Backend;
  /** Logical maximum plaintext/stream length; minimum 16, default 65536. Memory stays at one 64 KiB page. */
  capacity?: number;
  /** Caller-loaded module bytes. */
  modules?: Salsa20Modules;
  /** Exact Wasm instances on one page. Exclusive by default; mode: 'shared' allows other live keys. */
  instances?: WasmInstances<Salsa20Modules>;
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
  /** Erase this key's state and disable calls. A shared workspace is wiped if this key is resident. Safe to repeat. */
  destroy(): void;
}

/** Copy a 32-byte key and prepare Salsa20/20 in one fixed 64 KiB page, independent of capacity. */
export function createSalsa20(key: Uint8Array, options: Salsa20Options): Salsa20;
