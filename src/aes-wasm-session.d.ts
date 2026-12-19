import { AES, AESModules } from './aes.js';
import { AESXTS, AESXTSModules } from './aes-xts.js';
import { WasmBinary, WasmInstances } from './prepare.js';

/** Complete-message AES operations supported by directional Wasm sessions. */
export type AESMode = 'ctr' | 'cbc' | 'gcm' | 'ccm' | 'kw' | 'kwp' | 'xts';

/** Existing split kernels for this mode and direction. */
export type AESOperationModules<M extends AESMode, D extends 'encrypt' | 'decrypt'> =
  M extends 'gcm' ? Pick<AESModules, 'aes' | 'ctr' | 'ctrSimd'> & { ghash: WasmBinary } :
  M extends 'ccm' ? Pick<AESModules, 'aes'> &
    ({ ctr: WasmBinary; ctrSimd?: never } | { ctr?: never; ctrSimd: WasmBinary }) :
  M extends 'ctr' ? Pick<AESModules, 'aes' | 'ctr' | 'ctrSimd'> :
  M extends 'xts' ? (D extends 'encrypt' ? Pick<AESXTSModules, 'aes' | 'forwardSimd'> :
    Pick<AESXTSModules, 'aes' | 'inverse' | 'inverseSimd'>) :
  D extends 'encrypt' ? Pick<AESModules, 'aes'> :
  M extends 'cbc' ? Pick<AESModules, 'aes' | 'inverse' | 'inverseSimd'> :
    Pick<AESModules, 'aes' | 'inverse'>;

/** One exact, mode-specific Wasm binary. No other kernel is loaded as a fallback. */
export interface AESOperationKernel {
  /** Scalar or SIMD binary for the requested mode and direction. */
  kernel: WasmBinary;
  aes?: never;
  inverse?: never;
  ctr?: never;
  ghash?: never;
  ctrSimd?: never;
  inverseSimd?: never;
  forwardSimd?: never;
}

/** One caller-owned operation instance, with no split fallback instances. */
export interface AESOperationKernelInstances {
  /** Scalar or SIMD instance for the requested mode and direction. */
  kernel: WebAssembly.Instance;
  /** Imported fixed memory, when the instance does not re-export it. */
  memory?: WebAssembly.Memory;
  aes?: never;
  inverse?: never;
  ctr?: never;
  ghash?: never;
  ctrSimd?: never;
  inverseSimd?: never;
  forwardSimd?: never;
}

/** Pass exact module bytes or instances. GCM uses two pages; exact CBC decryption and XTS kernels use one. */
export type AESOperationOptions<M extends AESMode, D extends 'encrypt' | 'decrypt'> = {
  /** Maximum bytes per call; defaults to 65536 bytes with bounded working windows. */
  capacity?: number;
} & (
  { modules: AESOperationModules<M, D>; instances?: never } |
  { instances: WasmInstances<AESOperationModules<M, D>>; modules?: never } |
  (M extends 'ccm' ? never : { modules: AESOperationKernel; instances?: never }) |
  (M extends 'ccm' ? never : { instances: AESOperationKernelInstances; modules?: never })
);

type Encrypt<M extends AESMode> =
  M extends 'ctr' ? AES['ctr'] : M extends 'cbc' ? AES['cbcEncrypt'] :
  M extends 'gcm' ? AES['gcmEncrypt'] : M extends 'ccm' ? AES['ccmEncrypt'] :
  M extends 'kw' ? AES['kwWrap'] : M extends 'kwp' ? AES['kwpWrap'] : AESXTS['encrypt'];
type Decrypt<M extends AESMode> =
  M extends 'ctr' ? AES['ctr'] : M extends 'cbc' ? AES['cbcDecrypt'] :
  M extends 'gcm' ? AES['gcmDecrypt'] : M extends 'ccm' ? AES['ccmDecrypt'] :
  M extends 'kw' ? AES['kwUnwrap'] : M extends 'kwp' ? AES['kwpUnwrap'] : AESXTS['decrypt'];

interface Session {
  /** Wasm is selected by this entry; no JS fallback is loaded. */
  readonly backend: 'wasm';
  /** Whether an accelerator for this operation was selected. */
  readonly simd: boolean;
  /** Logical message capacity in bytes. */
  readonly capacity: number;
  /** Wipe key material and release a caller-owned workspace. Safe to repeat. */
  destroy(): void;
}
/** Encryption only. Use a unique nonce where required, and an unpredictable IV for CBC. */
export interface AESCipher<M extends AESMode> extends Session {
  /** Process a complete message with the same arguments and result as the corresponding AES method. */
  readonly encrypt: Encrypt<M>;
}
/** Decryption only. Authentication, padding and failure behavior match the corresponding AES method. */
export interface AESDecipher<M extends AESMode> extends Session {
  /** Decrypt or unwrap one complete message. GCM never exposes unauthenticated plaintext. */
  readonly decrypt: Decrypt<M>;
}
/** Create an encryptor for one AES mode. `modules: { kernel }` is exact and has no fallback. */
export function createAESCipher<M extends AESMode>(mode: M, key: Uint8Array, options: AESOperationOptions<M, 'encrypt'>): AESCipher<M>;
/** Create a decryptor for one AES mode. `modules: { kernel }` is exact and has no fallback. */
export function createAESDecipher<M extends AESMode>(mode: M, key: Uint8Array, options: AESOperationOptions<M, 'decrypt'>): AESDecipher<M>;
