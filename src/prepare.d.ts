/** Opaque compiled code, created by prepareModules; contains no context memory or keys. */
export interface PreparedWasmModule {
  /** Original binary length. Package artifacts are build-audited to at most 4096 bytes. */
  readonly byteLength: number;
  /** Runtime marker for reuse across CommonJS and ESM package copies. */
  readonly __preparedWasmModule: true;
}

/** Raw Wasm bytes or code synchronously compiled by prepareModules. */
export type WasmBinary = Uint8Array | PreparedWasmModule;

/**
 * Caller-owned scalar and optional SIMD instances under the same names as the
 * binaries. The caller must pass matching kernels that use the same fixed,
 * unshared memory and must not reuse that memory while a context is live.
 * Supplying instances selects them even when a modules field is also present.
 * Use kernels from the matching release; an Instance does not expose its source bytes.
 */
export type WasmInstances<T> = {
  readonly [K in keyof T]: T[K] extends undefined ? never : WebAssembly.Instance
} & {
  /** Optional for kernels that export their imported memory; otherwise required. */
  readonly memory?: WebAssembly.Memory;
};

/** Preserve module names and optional entries while replacing bytes with compiled code. */
export type PreparedModules<T> = {
  readonly [K in keyof T]: T[K] extends undefined ? never :
    T[K] extends WasmBinary ? PreparedWasmModule : PreparedWasmModule | undefined;
};

/**
 * Compile each supplied binary once for reuse by any number of independent contexts.
 * Compiles each binary and checks optional SIMD support synchronously. Package
 * artifacts are build-audited to at most 4096 bytes, but this function does not
 * enforce that limit. Source bytes may subsequently be released or changed.
 * Oversized, modified or ABI-incompatible caller modules are unsupported and
 * have undefined behavior. Does not retain keys, instances or memory.
 * Requires WebAssembly; unsupported optional SIMD entries retain scalar fallback.
 */
export function prepareModules<T extends { [K in keyof T]: WasmBinary | undefined }>(modules: T): PreparedModules<T>;
