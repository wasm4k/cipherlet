import { ChaCha20Backend } from './chacha20.js';

/** Select scalar chacha and optional chachaSimd with synchronous scalar fallback.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const chachaWasm: ChaCha20Backend;
