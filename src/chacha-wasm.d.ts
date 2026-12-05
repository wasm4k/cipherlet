import { ChaCha20Backend } from './chacha20.js';

/** Wasm backend; requires scalar modules and selects optional SIMD synchronously. Loads no JavaScript fallback.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const chachaWasm: ChaCha20Backend;
