import { AESBackend } from './aes.js';

/** General multi-mode Wasm backend; requires its scalar modules and checks optional SIMD synchronously. Loads no JavaScript fallback.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const aesWasm: AESBackend;
