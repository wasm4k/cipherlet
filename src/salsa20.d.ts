import { WasmBinary } from './prepare.js';

/** Backend from the matching JavaScript or Wasm entry; its callable ABI is private. */
export interface Salsa20Backend {
  readonly __salsa20Backend: true;
}

/** Freestanding Salsa20/XSalsa20 and Poly1305 kernel. Package artifacts are audited to at most 4096 bytes. */
export type Salsa20Modules =
  /** Caller-loaded scalar salsa.wasm; selected alone. */
  { salsa: WasmBinary; salsaSimd?: never } |
  /** Caller-supplied complete SIMD kernel; selected alone. Setup throws if the browser cannot use it. */
  { salsaSimd: WasmBinary; salsa?: never };

/** Caller-owned instance for exactly one complete Salsa kernel on a fixed page. */
export type Salsa20Instances =
  { salsa: WebAssembly.Instance; salsaSimd?: never; memory?: WebAssembly.Memory } |
  { salsaSimd: WebAssembly.Instance; salsa?: never; memory?: WebAssembly.Memory };
/** Options read only during explicit synchronous Salsa setup. */
export interface Salsa20Options {
  /** Explicitly imported JavaScript or Wasm backend. No backend is loaded implicitly. */
  backend: Salsa20Backend;
  /** Logical maximum plaintext/stream length; minimum 16, default 65536. Memory stays at one 64 KiB page. */
  capacity?: number;
  /** Caller-loaded module bytes. */
  modules?: Salsa20Modules;
  /** Exact caller-owned scalar or SIMD Wasm instance on one page; memory ownership is the caller's responsibility. */
  instances?: Salsa20Instances;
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
  /** Whether the exact Salsa SIMD kernel was selected. False for JS and scalar Wasm. */
  readonly simd: boolean;
  /** Maximum stream bytes per call. */
  readonly capacity: number;
  /**
   * XOR raw Salsa20 into caller output; nonce is 8 bytes. Output needs input.length bytes.
   * The optional counterLow and counterHigh are unsigned 32-bit halves of a 64-bit block counter.
   * Both default to zero; wrap past 2^64 blocks is rejected. Returns bytes written.
   */
  xor(nonce: Uint8Array, input: Uint8Array, output: Uint8Array, counterLow?: number, counterHigh?: number): number;
  /** Erase this key's state and disable calls. Safe to repeat. */
  destroy(): void;
}

/** Copy a 32-byte key and prepare Salsa20/20 in one fixed 64 KiB page, independent of capacity. */
export function createSalsa20(key: Uint8Array, options: Salsa20Options): Salsa20;
