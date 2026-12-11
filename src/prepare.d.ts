declare const preparedModuleBrand: unique symbol;

/** Opaque compiled code, created by prepareModules; contains no context memory or keys. */
export interface PreparedWasmModule {
  /** Checked size of the original binary, at most 4096 bytes. */
  readonly byteLength: number;
  readonly [preparedModuleBrand]: true;
}

/** Raw Wasm bytes or code synchronously compiled by prepareModules. */
export type WasmBinary = Uint8Array | PreparedWasmModule;

/**
 * Exact, caller-owned scalar and optional SIMD instances, under the same names
 * as the binaries. They must all import the same fixed, unshared memory.
 * Use kernels from the matching release; an Instance does not expose its source bytes.
 */
export type WasmInstances<T> = { readonly [K in keyof T]: WebAssembly.Instance } & {
  /** Optional for kernels that export their imported memory; otherwise required. */
  readonly memory?: WebAssembly.Memory;
  /**
   * Default: 'exclusive', one live key per memory. With 'shared', multiple live
   * keys take turns on the same unshared memory. A key switch restores prepared
   * state. Calls are synchronous and must not re-enter the slot. Destroy every key.
   */
  readonly mode?: 'exclusive' | 'shared';
};

/** Preserve module names and optional entries while replacing bytes with compiled code. */
export type PreparedModules<T> = {
  readonly [K in keyof T]: T[K] extends WasmBinary ? PreparedWasmModule : PreparedWasmModule | undefined;
};

/**
 * Compile each supplied binary once for reuse by any number of independent contexts.
 * Checks the 4096-byte cap and optional SIMD support synchronously. Source bytes may
 * subsequently be released or changed. Does not retain keys, instances or memory.
 * Requires WebAssembly; unsupported optional SIMD entries retain scalar fallback.
 */
export function prepareModules<T extends { [K in keyof T]: WasmBinary | undefined }>(modules: T): PreparedModules<T>;
