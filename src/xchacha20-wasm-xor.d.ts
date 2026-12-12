import { XChaCha20 } from './xchacha20.js';
import { WasmBinary, WasmInstances } from './prepare.js';

/** Supply at least one kernel. When both are supplied, setup selects exactly one. */
export type XChaChaXorModules =
  { chachaSimd: WasmBinary; chacha?: WasmBinary } | { chacha: WasmBinary; chachaSimd?: WasmBinary };
/** Import the scalar or SIMD implementation explicitly; a SIMD-only request requires a supported engine. */
export type XChaChaXorOptions = {
  /** Maximum plaintext bytes per call; defaults to 65536. The workspace is one fixed page. */
  capacity?: number;
} & ({ modules: XChaChaXorModules; instances?: never } |
     { instances: WasmInstances<XChaChaXorModules>; modules?: never });
/** Raw XChaCha20, without authentication. Never reuse a key/nonce pair. */
export interface XChaChaXor extends Pick<XChaCha20, 'capacity' | 'simd' | 'xor' | 'destroy'> {
  /** Wasm is selected explicitly by this entry. */
  readonly backend: 'wasm';
}
/** Open a raw XChaCha20 XOR session using one Wasm kernel. Accepts 24-byte nonces. */
export function createXChaCha20Xor(key: Uint8Array, options: XChaChaXorOptions): XChaChaXor;
