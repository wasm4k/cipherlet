import { createAES, AES, AESModules } from '../src/index';
const bytes = new Uint8Array(16);
const modules: AESModules = { aes: bytes, inverse: bytes, ghash: bytes, ctr: bytes };
modules.ctrSimd = bytes;
modules.inverseSimd = bytes;
const cipher: AES = createAES(bytes, { modules, capacity: 65536, backend: 'wasm' });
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
