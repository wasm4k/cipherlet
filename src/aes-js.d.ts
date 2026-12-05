import { AESBackend } from './aes.js';

/** Handwritten JavaScript backend; loads no Wasm.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const aesJS: AESBackend;
