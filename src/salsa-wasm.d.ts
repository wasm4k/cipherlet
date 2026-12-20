import { Salsa20Backend } from './salsa20.js';

/** Select scalar Wasm plus an optional Salsa SIMD stream accelerator.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const salsaWasm: Salsa20Backend;
