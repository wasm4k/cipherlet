'use strict';

var createAES = require('./aes.js').createAES;
var createAESXTS = require('./aes-xts.js').createAESXTS;
var aesWasm = require('./aes-wasm.js').aesWasm;
var singleAESWasmTools = require('./aes-single-wasm.js');
var singleAESWasm = singleAESWasmTools.backendFor;
var createSession = require('./wasm-session.js');

function open(mode, key, options, encrypt) {
  options = options || {};
  var counter = mode === 'ctr' || mode === 'ccm' || mode === 'gcm';
  var wrap = mode === 'kw' || mode === 'kwp', xts = mode === 'xts';
  if (!counter && !wrap && !xts && mode !== 'cbc') throw new Error('unknown AES mode');
  var inverse = !encrypt && (mode === 'cbc' || wrap || xts);
  var direction = encrypt ? 'encrypt' : 'decrypt', method;
  if (xts) method = direction;
  else if (mode === 'ctr') method = 'ctr';
  else if (wrap) method = mode + (encrypt ? 'Wrap' : 'Unwrap');
  else method = mode + (encrypt ? 'Encrypt' : 'Decrypt');
  var suppliedKernels = options.modules || options.instances;
  if (suppliedKernels && Object.prototype.hasOwnProperty.call(suppliedKernels, 'kernelSimd') &&
      !Object.prototype.hasOwnProperty.call(suppliedKernels, 'kernel'))
    throw new Error('AES SIMD kernel requires a scalar fallback');
  var single = options.modules && Object.prototype.hasOwnProperty.call(options.modules, 'kernel') ||
    options.instances && Object.prototype.hasOwnProperty.call(options.instances, 'kernel');
  if (single) {
    if (xts) {
      return createSession(createAESXTS, singleAESWasmTools.xtsBackendFor(encrypt), key,
        options, false, method, direction);
    }
    return createSession(createAES, singleAESWasm(mode, encrypt), key, options,
      mode === 'gcm', method, direction);
  }
  var selectedModules = options.modules || options.instances;
  var hasCcmCtr = !!selectedModules && Object.prototype.hasOwnProperty.call(selectedModules, 'ctr');
  var hasCcmCtrSimd = !!selectedModules && Object.prototype.hasOwnProperty.call(selectedModules, 'ctrSimd');
  if (mode === 'ccm' && selectedModules && !hasCcmCtr)
    throw new Error('CCM requires a scalar CTR kernel');
  var standaloneCtrSimd = mode === 'ccm' && hasCcmCtrSimd;
  function backend(options, xts, owner) {
    var core = aesWasm.openSelected(options, xts, owner, inverse, counter,
      inverse && !wrap, xts && encrypt, standaloneCtrSimd, mode === 'ccm');
    core.extraModes = wrap || mode === 'ccm';
    return core;
  }
  backend.withInstances = aesWasm.withInstances;
  backend.instanceName = 'aes';
  return createSession(xts ? createAESXTS : createAES, backend, key, options || {},
    mode === 'gcm', method, direction);
}

/**
 * Prepare only the Wasm kernels for encryption in one AES mode. Each call
 * processes a complete message with the same arguments as that AES operation.
 * @template {import('./aes-wasm-session').AESMode} M
 * @param {M} mode AES mode (lowercase).
 * @param {Uint8Array} key Raw AES key; XTS takes a pair of distinct keys.
 * @param {import('./aes-wasm-session').AESOperationOptions<M, 'encrypt'>} options Caller-loaded binaries or instances.
 * @returns {import('./aes-wasm-session').AESCipher<M>} Encryption session; destroy after use.
 */
exports.createAESCipher = function (mode, key, options) { return open(mode, key, options, true); };

/**
 * Prepare only the Wasm kernels for decryption in one AES mode. GCM and CCM
 * use forward AES for decryption. Authentication and padding behavior match
 * the corresponding complete-message method of createAES or createAESXTS.
 * @template {import('./aes-wasm-session').AESMode} M
 * @param {M} mode AES mode (lowercase).
 * @param {Uint8Array} key Raw AES key; XTS takes a pair of distinct keys.
 * @param {import('./aes-wasm-session').AESOperationOptions<M, 'decrypt'>} options Caller-loaded binaries or instances.
 * @returns {import('./aes-wasm-session').AESDecipher<M>} Decryption session; destroy after use.
 */
exports.createAESDecipher = function (mode, key, options) { return open(mode, key, options, false); };
