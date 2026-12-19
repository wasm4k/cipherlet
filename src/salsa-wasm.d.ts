import { Salsa20Backend } from './salsa20.js';

/** Select exactly one complete Wasm kernel: salsa or salsaSimd. Unsupported SIMD throws at setup.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const salsaWasm: Salsa20Backend;
