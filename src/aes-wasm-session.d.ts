import { AES, AESModules } from './aes.js';
import { AESXTS, AESXTSModules } from './aes-xts.js';
import { WasmBinary, WasmInstances } from './prepare.js';

/** Complete-message AES operations supported by directional Wasm sessions. */
export type AESMode = 'ctr' | 'cbc' | 'gcm' | 'ccm' | 'kw' | 'kwp' | 'xts';

// Keep mode inference anchored to the explicit `mode` argument on TS versions
// that predate the built-in NoInfer type.
type NoInferMode<M extends AESMode> = [M][M extends any ? 0 : never];

/**
 * Split kernels for this mode and direction. For CCM, supply aes with either
 * ctr and optional ctr-simd or aes-ctr and optional aes-ctr-simd.
 */
export type AESOperationModules<M extends AESMode, D extends 'encrypt' | 'decrypt'> =
  M extends 'gcm' ? Pick<AESModules, 'aes' | 'ctr' | 'ctrSimd'> & { ghash: WasmBinary } :
  M extends 'ccm' ? Pick<AESModules, 'aes'> & { ctr: WasmBinary; ctrSimd?: WasmBinary } :
  M extends 'ctr' ? Pick<AESModules, 'aes' | 'ctr' | 'ctrSimd'> :
  M extends 'xts' ? (D extends 'encrypt' ? Pick<AESXTSModules, 'aes' | 'forwardSimd'> :
    Pick<AESXTSModules, 'aes' | 'inverse' | 'inverseSimd'>) :
  D extends 'encrypt' ? Pick<AESModules, 'aes'> :
  M extends 'cbc' ? Pick<AESModules, 'aes' | 'inverse' | 'inverseSimd'> :
    Pick<AESModules, 'aes' | 'inverse'>;

type AESOperationAcceleration<M extends AESMode, D extends 'encrypt' | 'decrypt'> =
  M extends 'ctr' | 'gcm' ? WasmBinary :
  M extends 'cbc' ? (D extends 'decrypt' ? WasmBinary : never) : never;
type AESOperationInstanceAcceleration<M extends AESMode, D extends 'encrypt' | 'decrypt'> =
  M extends 'ctr' | 'gcm' ? WebAssembly.Instance :
  M extends 'cbc' ? (D extends 'decrypt' ? WebAssembly.Instance : never) : never;

/** One scalar operation binary and an optional matching SIMD accelerator. */
export interface AESOperationKernel<M extends AESMode = AESMode, D extends 'encrypt' | 'decrypt' = 'encrypt' | 'decrypt'> {
  /** Scalar binary for the requested mode and direction. */
  kernel: WasmBinary;
  /**
   * SIMD binary for the same operation. Setup selects `kernel` when SIMD is unavailable.
   * CBC decryption also uses the scalar kernel for short inputs and tails.
   */
  kernelSimd?: AESOperationAcceleration<M, D>;
  aes?: never;
  inverse?: never;
  ctr?: never;
  ghash?: never;
  ctrSimd?: never;
  inverseSimd?: never;
  forwardSimd?: never;
}

/** Caller-owned scalar operation instance and optional matching SIMD accelerator. */
export interface AESOperationKernelInstances<M extends AESMode = AESMode, D extends 'encrypt' | 'decrypt' = 'encrypt' | 'decrypt'> {
  /** Scalar instance for the requested mode and direction. */
  kernel: WebAssembly.Instance;
  /** SIMD instance for the same operation when the caller has instantiated it. */
  kernelSimd?: AESOperationInstanceAcceleration<M, D>;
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

/** Supply split or standalone kernels as binaries or instances. GCM uses two pages. Other modes use one. */
export type AESOperationOptions<M extends AESMode, D extends 'encrypt' | 'decrypt'> = {
  /** Maximum bytes per call; defaults to 65536 bytes with bounded working windows. */
  capacity?: number;
} & (
  { modules: AESOperationModules<M, D>; instances?: never } |
  { instances: WasmInstances<AESOperationModules<M, D>>; modules?: never } |
  (M extends 'ccm' ? never : { modules: AESOperationKernel<M, D>; instances?: never }) |
  (M extends 'ccm' ? never : { instances: AESOperationKernelInstances<M, D>; modules?: never })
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
/** Create an encryptor for one AES mode. A supplied SIMD module falls back synchronously to its scalar `kernel`. */
export function createAESCipher<M extends AESMode>(mode: M, key: Uint8Array, options: AESOperationOptions<NoInferMode<M>, 'encrypt'>): AESCipher<M>;
/** Create a decryptor for one AES mode. A supplied SIMD module falls back synchronously to its scalar `kernel`. */
export function createAESDecipher<M extends AESMode>(mode: M, key: Uint8Array, options: AESOperationOptions<NoInferMode<M>, 'decrypt'>): AESDecipher<M>;
