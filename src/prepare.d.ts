declare const preparedModuleBrand: unique symbol;

/** Opaque compiled code, created by prepareModules; contains no context memory or keys. */
export interface PreparedWasmModule {
  /** Checked size of the original binary, at most 4096 bytes. */
  readonly byteLength: number;
  readonly [preparedModuleBrand]: true;
}

/** Raw Wasm bytes or code synchronously compiled by prepareModules. */
export type WasmBinary = Uint8Array | PreparedWasmModule;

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
