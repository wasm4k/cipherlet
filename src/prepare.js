'use strict';

// Compiled code contains no context memory or keys. Keep its checked size with
// it so reusing a module never bypasses the per-binary size limit.
function PreparedModule(bytes, optional) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > 4096) throw new Error('Wasm module size');
  this.byteLength = this.length = bytes.byteLength;
  var supported = !optional || (typeof WebAssembly.validate === 'function' && WebAssembly.validate(bytes));
  this.module = supported ? new WebAssembly.Module(bytes) : null;
  Object.freeze(this);
}

/** @internal Validate the accepted binary representations. */
exports.valid = function (value) {
  return value instanceof Uint8Array || value instanceof PreparedModule;
};
/** @internal Resolve checked code or compile caller-provided bytes. */
exports.module = function (value) {
  return value instanceof PreparedModule ? value.module : new WebAssembly.Module(value);
};
/** @internal Test optional SIMD code once during setup. */
exports.supported = function (value) {
  return value instanceof PreparedModule ? !!value.module :
    typeof WebAssembly.validate === 'function' && WebAssembly.validate(value);
};
/**
 * Compile a caller-owned set of Wasm binaries synchronously for reuse.
 * Each binary is checked against the 4096-byte cap before compilation.
 * Optional names ending in Simd retain scalar fallback when unsupported.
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
        value: bytes instanceof PreparedModule ? bytes : new PreparedModule(bytes, name.slice(-4) === 'Simd'),
        enumerable: true
      });
    }
  }
  return Object.freeze(result);
};
