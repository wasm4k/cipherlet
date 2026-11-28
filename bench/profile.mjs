// Run separately from benchmarks: V8 profiling/tracing changes execution cost.
import assert from 'node:assert/strict';
import lib from '../src/index.js';
import { loadModules, loadChaChaModules } from '../tools/modules.mjs';
import { fixture } from './cases.mjs';

const algorithm = process.env.PROFILE_CIPHER || 'chacha';
const mode = process.env.PROFILE_MODE || (algorithm === 'aes' ? 'cbc' : 'aead');
const backend = process.env.PROFILE_BACKEND || 'js';
const size = Number(process.env.PROFILE_SIZE || 4096), seconds = Number(process.env.PROFILE_SECONDS || 10);
assert(['aes', 'chacha'].includes(algorithm) && ['js', 'wasm'].includes(backend));
assert((algorithm === 'aes' ? ['ctr', 'cbc', 'gcm'] : ['xor', 'aead']).includes(mode));
assert(Number.isInteger(size) && size >= 16 && size <= 1048576 && seconds > 0 && seconds <= 60);
const f = fixture(256, size), output = new Uint8Array(size + 16);
const modules = backend === 'wasm' ? (algorithm === 'aes' ? loadModules : loadChaChaModules)(process.env.CRYPTO4K_BUILD_DIR) : undefined;
if (modules && process.env.PROFILE_SCALAR === '1') {
  delete modules.ctrSimd; delete modules.inverseSimd; delete modules.chachaSimd;
}
const context = lib[algorithm === 'aes' ? 'createAES' : 'createChaCha20'](f.key, { backend, modules, capacity: 1048576 });
const run = mode === 'xor' ? () => context.xor(f.iv12, f.input, output)
  : mode === 'aead' ? () => context.encrypt(f.iv12, f.input, output, f.aad)
  : mode === 'ctr' ? () => context.ctr(f.iv16, f.input, output)
  : mode === 'cbc' ? () => context.cbcEncrypt(f.iv16, f.input, output)
  : () => context.gcmEncrypt(f.iv12, f.input, output, f.aad);
const deadline = performance.now() + seconds * 1000;
while (performance.now() < deadline) for (let i = 0; i < 64; i++) run();
context.destroy();
console.log('Profile workload completed:', algorithm, mode, backend, size);
