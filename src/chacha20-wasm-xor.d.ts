import { ChaCha20 } from './chacha20.js';
import { WasmBinary, WasmInstances } from './prepare.js';

/** Supply the scalar kernel and optionally a SIMD kernel with scalar fallback. */
export interface ChaChaXorModules {
  chacha: WasmBinary;
  chachaSimd?: WasmBinary;
}
/** Import the scalar kernel and optionally a SIMD accelerator selected during synchronous setup. */
export type ChaChaXorOptions = {
  /** Maximum plaintext bytes per call; defaults to 65536. The workspace is one fixed page. */
  capacity?: number;
} & ({ modules: ChaChaXorModules; instances?: never } |
     { instances: WasmInstances<ChaChaXorModules>; modules?: never });
/** Raw ChaCha20, without authentication. Never reuse a key/nonce pair. */
export interface ChaChaXor extends Pick<ChaCha20, 'capacity' | 'simd' | 'xor' | 'destroy'> {
  /** Wasm is selected explicitly by this entry. */
  readonly backend: 'wasm';
}
/** Open a raw IETF ChaCha20 XOR session with scalar fallback for optional SIMD. Accepts 12-byte nonces. */
export function createChaCha20Xor(key: Uint8Array, options: ChaChaXorOptions): ChaChaXor;
