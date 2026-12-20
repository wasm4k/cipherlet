'use strict';

// Compiled code contains no context memory or keys. Package binaries are
// audited at build time. Caller-provided code is trusted ABI input at runtime.
function PreparedModule(bytes, optional) {
  this.byteLength = this.length = bytes.byteLength;
  var supported = !optional || (typeof WebAssembly.validate === 'function' && WebAssembly.validate(bytes));
  this.module = supported ? new WebAssembly.Module(bytes) : null;
  this.__preparedWasmModule = true;
  Object.freeze(this);
}

/** @internal Resolve checked code or compile caller-provided bytes. */
exports.module = function (value) {
  return value && value.__preparedWasmModule === true ? value.module : new WebAssembly.Module(value);
};
/** @internal Test optional SIMD code once during setup. */
exports.supported = function (value) {
  return value && value.__preparedWasmModule === true ? !!value.module :
    typeof WebAssembly.validate === 'function' && WebAssembly.validate(value);
};
/**
 * Compile a caller-owned set of Wasm binaries synchronously for reuse.
 * Optional names ending in Simd retain scalar fallback when unsupported.
 * Package size limits are enforced by the build and package audit, not here.
 * Caller-supplied oversized or ABI-incompatible modules have undefined behavior.
 * Contexts created from the result still own independent memory and keys.
 * @param {Object} modules Named Uint8Array binaries or previously prepared modules.
 * @returns {Object} Frozen module set; source bytes can subsequently be released or changed.
 */
exports.prepareModules = function (modules) {
  if (!modules || typeof modules !== 'object') throw new Error('Wasm modules required');
  if (typeof WebAssembly !== 'object') throw new Error('WebAssembly required');
  var result = {}, name, bytes;
  for (name in modules) if (Object.prototype.hasOwnProperty.call(modules, name)) {
    bytes = modules[name];
    if (bytes !== undefined) {
      Object.defineProperty(result, name, {
        value: bytes && bytes.__preparedWasmModule === true ? bytes :
          new PreparedModule(bytes, name.slice(-4) === 'Simd'),
        enumerable: true
      });
    }
  }
  return Object.freeze(result);
};
