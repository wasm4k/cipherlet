import { ChaCha20Backend } from './chacha20.js';

/** Select chacha or chachaSimd. A lone SIMD kernel throws at setup if unsupported.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const chachaWasm: ChaCha20Backend;
