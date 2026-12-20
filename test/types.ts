import { createAES, AES, AESModules } from '../src/aes.js';
import { createChaCha20, ChaCha20, ChaCha20Modules } from '../src/chacha20.js';
import { createXChaCha20, XChaCha20 } from '../src/xchacha20.js';
import { aesWasm } from '../src/aes-wasm.js';
import { aesJS } from '../src/aes-js.js';
import { chachaWasm } from '../src/chacha-wasm.js';
import { chachaJS } from '../src/chacha-js.js';
import { salsaWasm } from '../src/salsa-wasm.js';
import { salsaJS } from '../src/salsa-js.js';
import { prepareModules, PreparedWasmModule } from '../src/prepare.js';
const bytes = new Uint8Array(16);
const modules: AESModules = { aes: bytes, inverse: bytes, ghash: bytes, ctr: bytes };
modules.ctrSimd = bytes;
modules.inverseSimd = bytes;
const cipher: AES = createAES(bytes, { modules, capacity: 65536, backend: aesWasm });
const length: number = cipher.ctr(bytes, bytes, bytes, 128);
const simd: boolean = cipher.simd;
cipher.cbcEncrypt(bytes, bytes, new Uint8Array(32));
cipher.cbcDecrypt(bytes, bytes, bytes);
cipher.gcmEncrypt(bytes, bytes, new Uint8Array(32), bytes, 128);
cipher.gcmDecrypt(bytes, new Uint8Array(32), bytes, bytes, 128);
cipher.destroy();
// @ts-expect-error strings must be encoded by the caller
createAES('key');
// @ts-expect-error no asynchronous backend
createAES(bytes, { backend: 'async' });
// @ts-expect-error output is mandatory to prevent per-call allocation
cipher.ctr(bytes, bytes);
void length;
void simd;
const chachaModules: ChaCha20Modules = { chacha: bytes };
const mixedChachaModules: ChaCha20Modules = { chacha: bytes, chachaSimd: bytes };
void mixedChachaModules;
const chacha: ChaCha20 = createChaCha20(new Uint8Array(32), { backend: chachaWasm, modules: chachaModules, capacity: 65536 });
const exactChachaSimd: ChaCha20Modules = { chacha: bytes, chachaSimd: bytes };
createChaCha20(new Uint8Array(32), { backend: chachaWasm, modules: exactChachaSimd });
chacha.xor(new Uint8Array(12), bytes, bytes, 0xffffffff);
chacha.encrypt(new Uint8Array(12), bytes, new Uint8Array(32), bytes);
chacha.decrypt(new Uint8Array(12), new Uint8Array(32), bytes, bytes);
chacha.destroy();
const chachaSimd: boolean = chacha.simd;
void chachaSimd;
// @ts-expect-error caller output is required
chacha.encrypt(bytes, bytes);
// @ts-expect-error no string key encoding in the runtime
createChaCha20('key');
const extended: XChaCha20 = createXChaCha20(new Uint8Array(32), { backend: chachaWasm, modules: chachaModules });
extended.xor(new Uint8Array(24), bytes, bytes, 1);
extended.encrypt(new Uint8Array(24), bytes, new Uint8Array(32), bytes);
extended.decrypt(new Uint8Array(24), new Uint8Array(32), bytes, bytes);
extended.destroy();
// @ts-expect-error caller output is mandatory
extended.encrypt(bytes, bytes);
// @ts-expect-error raw bytes only
createXChaCha20('key');
createXChaCha20(new Uint8Array(32), { backend: chachaWasm, modules: exactChachaSimd });
import { createSalsa20, Salsa20Modules, Salsa20 } from '../src/salsa20.js';
import { createXSalsa20, XSalsa20 } from '../src/xsalsa20.js';
import { createAESXTS, AESXTS } from '../src/aes-xts.js';
const salsaModules: Salsa20Modules = { salsa: bytes };
const salsaSimdModules: Salsa20Modules = { salsa: bytes, salsaSimd: bytes };
const salsa: Salsa20 = createSalsa20(new Uint8Array(32), { backend: salsaWasm, modules: salsaModules });
salsa.xor(new Uint8Array(8), bytes, bytes, 0xffffffff, 3);
salsa.destroy();
const xsalsa: XSalsa20 = createXSalsa20(new Uint8Array(32), { backend: salsaWasm, modules: salsaModules });
xsalsa.xor(new Uint8Array(24), bytes, bytes, 1, 2);
xsalsa.encrypt(new Uint8Array(24), bytes, new Uint8Array(32));
xsalsa.decrypt(new Uint8Array(24), new Uint8Array(32), bytes);
xsalsa.destroy();
createXSalsa20(new Uint8Array(32), { backend: salsaWasm, modules: salsaSimdModules });
const salsaBoth: Salsa20Modules = { salsa: bytes, salsaSimd: bytes };
createSalsa20(new Uint8Array(32), { backend: salsaWasm, modules: { salsa: bytes, salsaSimd: bytes } });
// @ts-expect-error secretbox does not accept AAD
xsalsa.encrypt(bytes, bytes, bytes, bytes);
// @ts-expect-error plain Salsa20 has no secretbox API
salsa.encrypt(bytes, bytes, bytes);
cipher.kwWrap(bytes, new Uint8Array(24));
cipher.kwUnwrap(new Uint8Array(24), bytes);
cipher.kwpWrap(bytes, new Uint8Array(24));
cipher.kwpUnwrap(new Uint8Array(24), bytes);
cipher.ccmEncrypt(new Uint8Array(13), bytes, new Uint8Array(24), bytes, 64);
cipher.ccmDecrypt(new Uint8Array(13), new Uint8Array(24), bytes, bytes, 64);
const xts: AESXTS = createAESXTS(new Uint8Array(64), { backend: aesWasm, modules: { aes: bytes, inverse: bytes, forwardSimd: bytes, inverseSimd: bytes }, capacity: 4096 });
xts.encrypt(bytes, bytes, bytes); xts.decrypt(bytes, bytes, bytes); xts.destroy();
// @ts-expect-error required output
xts.encrypt(bytes, bytes);

const compactAES = createAES(bytes, { backend: aesWasm, gcm: false, modules: { aes: bytes, inverse: bytes, ctr: bytes } });
const gcmEnabled: boolean = compactAES.gcm;
const wrappingLimit: number = compactAES.wrapCapacity;
compactAES.ctr(bytes, bytes, bytes); compactAES.destroy();
void gcmEnabled; void wrappingLimit;
// @ts-expect-error memory selection is a boolean setup option
createAES(bytes, { backend: aesWasm, gcm: 'false' });

const preparedAES = prepareModules(modules);
const preparedCode: PreparedWasmModule = preparedAES.aes;
createAES(bytes, { backend: aesWasm, modules: preparedAES });
createAES(bytes, { backend: aesWasm, modules: { ...modules, aes: preparedCode } });
createChaCha20(new Uint8Array(32), { backend: chachaWasm, modules: prepareModules(chachaModules) });
declare const exact: WebAssembly.Instance;
declare const heap: WebAssembly.Memory;
createChaCha20(new Uint8Array(32), { backend: chachaWasm, instances: { chacha: exact } });
createChaCha20(new Uint8Array(32), { backend: chachaWasm, instances: { chacha: exact, chachaSimd: exact } });
// @ts-expect-error a SIMD instance requires the scalar fallback instance
createChaCha20(new Uint8Array(32), { backend: chachaWasm, instances: { chachaSimd: exact } });
createXChaCha20(new Uint8Array(32), { backend: chachaWasm, instances: { chacha: exact, chachaSimd: exact, memory: heap } });
createXSalsa20(new Uint8Array(32), { backend: salsaWasm, instances: { salsa: exact } });
createXSalsa20(new Uint8Array(32), { backend: salsaWasm, instances: { salsa: exact, salsaSimd: exact } });
createSalsa20(new Uint8Array(32), { backend: salsaWasm, instances: { salsa: exact, salsaSimd: exact } });
createAES(bytes, { backend: aesWasm, instances: { aes: exact, inverse: exact, ctr: exact, ghash: exact } });
// @ts-expect-error caller-owned instances have no shared-key mode
createChaCha20(bytes, { backend: chachaWasm, instances: { chacha: exact, mode: 'shared' } });
createAESXTS(new Uint8Array(64), { backend: aesWasm, instances: { aes: exact, inverse: exact } });
// @ts-expect-error module bytes are not instantiated kernels
createSalsa20(new Uint8Array(32), { backend: salsaWasm, instances: { salsa: bytes } });
createXSalsa20(new Uint8Array(32), { backend: salsaWasm, modules: prepareModules(salsaModules) });
createAESXTS(new Uint8Array(64), { backend: aesWasm, modules: prepareModules({ aes: bytes, inverse: bytes }) });
prepareModules(preparedAES);
// @ts-expect-error module preparation accepts binary entries only
prepareModules({ aes: 'bytes' });
// @ts-expect-error prepared code must originate from prepareModules
const forged: PreparedWasmModule = { byteLength: 10 };
void forged;

createAES(bytes, { backend: aesJS });
createChaCha20(new Uint8Array(32), { backend: chachaJS });
createSalsa20(new Uint8Array(32), { backend: salsaJS });
// @ts-expect-error backend selection is mandatory
createAES(bytes);
// @ts-expect-error a backend from another cipher family is incompatible
createChaCha20(new Uint8Array(32), { backend: aesJS });
// @ts-expect-error string backend selection would pull in implicit implementations
createAES(bytes, { backend: 'js' });

import { createAESCipher, createAESDecipher } from '../src/aes-wasm-session.js';
import { createChaCha20Xor } from '../src/chacha20-wasm-xor.js';
import { createXChaCha20Xor } from '../src/xchacha20-wasm-xor.js';
const onlyCBC = createAESCipher('cbc', bytes, { modules: { aes: bytes } });
onlyCBC.encrypt(bytes, bytes, bytes);
const oneFileCTR = createAESCipher('ctr', bytes, { modules: { kernel: bytes } });
oneFileCTR.encrypt(bytes, bytes, bytes);
const oneFileGCM = createAESDecipher('gcm', bytes, { modules: { kernel: bytes } });
oneFileGCM.decrypt(bytes, bytes, bytes);
const oneFileCBC = createAESDecipher('cbc', bytes, { instances: { kernel: exact } });
oneFileCBC.decrypt(bytes, bytes, bytes);
createAESDecipher('cbc', bytes, { instances: { kernel: exact, kernelSimd: exact } });
createAESDecipher('cbc', bytes, { modules: { kernel: bytes, kernelSimd: bytes } });
const oneFileXTSEncrypt = createAESCipher('xts', new Uint8Array(32), { modules: { kernel: bytes } });
oneFileXTSEncrypt.encrypt(bytes, bytes, bytes);
const oneFileXTSDecrypt = createAESDecipher('xts', new Uint8Array(32), { instances: { kernel: exact } });
oneFileXTSDecrypt.decrypt(bytes, bytes, bytes);
createAESCipher('ccm', bytes, { modules: { aes: bytes, ctr: bytes } }).encrypt(bytes, bytes, bytes);
createAESDecipher('ccm', bytes, { modules: { aes: bytes, ctr: bytes, ctrSimd: bytes } }).decrypt(bytes, bytes, bytes);
// @ts-expect-error CCM requires AES CBC-MAC alongside fused CTR.
createAESCipher('ccm', bytes, { modules: { kernel: bytes } });
// @ts-expect-error CCM SIMD requires a scalar CTR fallback.
createAESDecipher('ccm', bytes, { modules: { aes: bytes, ctrSimd: bytes } });
createAESCipher('ctr', bytes, { modules: { kernel: bytes, kernelSimd: bytes } });
createAESDecipher('gcm', bytes, { instances: { kernel: exact, kernelSimd: exact, memory: heap } });
// @ts-expect-error CBC encryption has no exact SIMD replacement.
createAESCipher('cbc', bytes, { modules: { kernel: bytes, kernelSimd: bytes } });
// @ts-expect-error KW does not use a SIMD kernel.
createAESDecipher('kw', bytes, { modules: { kernel: bytes, kernelSimd: bytes } });
// @ts-expect-error KW does not use a SIMD instance.
createAESDecipher('kw', bytes, { instances: { kernel: exact, kernelSimd: exact } });
// @ts-expect-error standalone XTS modules do not provide a SIMD replacement.
createAESCipher('xts', new Uint8Array(32), { modules: { kernel: bytes, kernelSimd: bytes } });
// @ts-expect-error an exact operation cannot include unrelated split kernels
createAESCipher('ctr', bytes, { modules: { kernel: bytes, ctr: bytes } });
// @ts-expect-error an exact operation cannot include unrelated split instances
createAESCipher('ctr', bytes, { instances: { kernel: exact, aes: exact } });
// @ts-expect-error an encryption session does not expose decryption
onlyCBC.decrypt(bytes, bytes, bytes);
// @ts-expect-error CBC decryption requires the inverse kernel
createAESDecipher('cbc', bytes, { modules: { aes: bytes } });
createAESDecipher('gcm', bytes, { modules: { aes: bytes, ctr: bytes, ghash: bytes } }).decrypt(bytes, bytes, bytes);
// @ts-expect-error exact instances expose no shared-key mode
createAESCipher('kw', bytes, { instances: { aes: exact, mode: 'shared' } }).encrypt(bytes, bytes);
// @ts-expect-error KW takes no nonce or IV
createAESDecipher('kw', bytes, { modules: { aes: bytes, inverse: bytes } }).decrypt(bytes, bytes, bytes);
createChaCha20Xor(bytes, { modules: { chacha: bytes, chachaSimd: bytes } }).xor(bytes, bytes, bytes);
createChaCha20Xor(bytes, { instances: { chacha: exact, chachaSimd: exact } });
// @ts-expect-error a raw ChaCha session needs its scalar fallback
createChaCha20Xor(bytes, { modules: {} });
createXChaCha20Xor(bytes, { modules: { chacha: bytes, chachaSimd: bytes } }).xor(new Uint8Array(24), bytes, bytes);
// @ts-expect-error a raw XChaCha session needs its scalar fallback
createXChaCha20Xor(bytes, { modules: {} });
