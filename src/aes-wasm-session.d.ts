import { AES, AESModules } from './aes.js';
import { AESXTS, AESXTSModules } from './aes-xts.js';
import { WasmBinary, WasmInstances } from './prepare.js';

/** Complete-message AES operations supported by directional Wasm sessions. */
export type AESMode = 'ctr' | 'cbc' | 'gcm' | 'ccm' | 'kw' | 'kwp' | 'xts';

/** Only the kernels used by this mode and direction. SIMD companions are optional. */
export type AESOperationModules<M extends AESMode, D extends 'encrypt' | 'decrypt'> =
  M extends 'gcm' ? Pick<AESModules, 'aes' | 'ctr' | 'ctrSimd'> & { ghash: WasmBinary } :
  M extends 'ctr' | 'ccm' ? Pick<AESModules, 'aes' | 'ctr' | 'ctrSimd'> :
  M extends 'xts' ? (D extends 'encrypt' ? Pick<AESXTSModules, 'aes' | 'forwardSimd'> :
    Pick<AESXTSModules, 'aes' | 'inverse' | 'inverseSimd'>) :
  D extends 'encrypt' ? Pick<AESModules, 'aes'> :
  M extends 'cbc' ? Pick<AESModules, 'aes' | 'inverse' | 'inverseSimd'> :
    Pick<AESModules, 'aes' | 'inverse'>;

/** Pass binaries or exact instances. Capacity is a logical message limit; GCM alone uses two pages. */
export type AESOperationOptions<M extends AESMode, D extends 'encrypt' | 'decrypt'> = {
  /** Maximum plaintext bytes per call; defaults to 65536. KW/KWP keep their wrapping limit. */
  capacity?: number;
} & (
  { modules: AESOperationModules<M, D>; instances?: never } |
  { instances: WasmInstances<AESOperationModules<M, D>>; modules?: never }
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
/** Create an encryptor for one AES mode using only its selected Wasm kernels. */
export function createAESCipher<M extends AESMode>(mode: M, key: Uint8Array, options: AESOperationOptions<M, 'encrypt'>): AESCipher<M>;
/** Create a decryptor for one AES mode. CTR, CCM and GCM decryption use forward AES. */
export function createAESDecipher<M extends AESMode>(mode: M, key: Uint8Array, options: AESOperationOptions<M, 'decrypt'>): AESDecipher<M>;
