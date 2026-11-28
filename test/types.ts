import { createAES, AES, AESModules, createChaCha20, ChaCha20, ChaCha20Modules, createXChaCha20, XChaCha20 } from '../src/index';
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
const chachaModules: ChaCha20Modules = { chacha: bytes };
chachaModules.chachaSimd = bytes;
const chacha: ChaCha20 = createChaCha20(new Uint8Array(32), { modules: chachaModules, capacity: 65536 });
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
const extended: XChaCha20 = createXChaCha20(new Uint8Array(32), { modules: chachaModules });
extended.xor(new Uint8Array(24), bytes, bytes, 1);
extended.encrypt(new Uint8Array(24), bytes, new Uint8Array(32), bytes);
extended.decrypt(new Uint8Array(24), new Uint8Array(32), bytes, bytes);
extended.destroy();
// @ts-expect-error caller output is mandatory
extended.encrypt(bytes, bytes);
// @ts-expect-error raw bytes only
createXChaCha20('key');
