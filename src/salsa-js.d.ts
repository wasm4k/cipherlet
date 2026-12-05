import { Salsa20Backend } from './salsa20.js';

/** Handwritten JavaScript backend; loads no Wasm.
 * Pass as options.backend to the matching cipher factory. Uses fixed memory. */
export const salsaJS: Salsa20Backend;
