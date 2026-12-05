import { ChaCha20Backend } from './chacha20.js';

/** Handwritten JavaScript backend; loads no Wasm.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const chachaJS: ChaCha20Backend;
