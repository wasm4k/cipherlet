import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { createRequire } from 'node:module';
import lib from './library.js';
import { loadChaChaModules } from '../tools/modules.mjs';
import { chachaVectors, checkChaCha } from './chacha-vectors.mjs';

const modules = loadChaChaModules(process.env.CRYPTO4K_BUILD_DIR), scalarModules = { chacha: modules.chacha }, vectors = chachaVectors();
const checks = checkChaCha(lib, modules, vectors);
const extendedChecks = checkChaCha(lib, modules, chachaVectors(true), true);
let exactChecks = 0, exactExtendedChecks = 0;
if (modules.chachaSimd && typeof WebAssembly.validate === 'function' && WebAssembly.validate(modules.chachaSimd)) {
  const names = WebAssembly.Module.exports(new WebAssembly.Module(modules.chachaSimd)).map(item => item.name);
  const complete = ['r', 'h', 'k', 'u', 'f', 'b'].every(name => names.includes(name));
  if (complete) {
    const exact = { chachaSimd: modules.chachaSimd };
    exactChecks = checkChaCha(lib, exact, vectors, false, ['simd']);
    exactExtendedChecks = checkChaCha(lib, exact, chachaVectors(true), true, ['simd']);
  } else {
    assert.throws(() => lib.createChaCha20(new Uint8Array(32), {
      backend: 'wasm', modules: { chachaSimd: modules.chachaSimd }
    }), /complete ChaCha SIMD kernel/);
  }
}
for (const extended of [false, true]) for (const backend of ['js', 'wasm']) {
  const key = new Uint8Array(32), nonce = new Uint8Array(extended ? 24 : 12), input = new Uint8Array(65), out = new Uint8Array(81);
  const factory = extended ? lib.createXChaCha20 : lib.createChaCha20;
  const ctx = factory(key, { backend, modules: scalarModules, capacity: 65 });
  ctx.xor(nonce, input.subarray(0, 64), out, 0xffffffff);
  assert.throws(() => ctx.xor(nonce, input, out, 0xffffffff), /counter/);
  for (const counter of [-1, 0x100000000, 1.5, NaN, Infinity]) assert.throws(() => ctx.xor(nonce, input, out, counter), /counter/);
  assert.throws(() => ctx.xor(new Uint8Array(8), input, out), /nonce/);
  assert.throws(() => ctx.encrypt(nonce, input, input), /capacity/);
  assert.throws(() => ctx.xor(nonce, out, out), /capacity/);
  out.fill(99); assert.equal(ctx.decrypt(nonce, input.subarray(0, 15), out), -1);
  assert(out.every(x => x === 99));
  // AAD may be larger than capacity and may overlap the caller's output.
  const aad = new Uint8Array(130579).fill(19), expected = new Uint8Array(81);
  ctx.encrypt(nonce, input, expected, aad); ctx.encrypt(nonce, input, aad, aad);
  assert.deepEqual(aad.subarray(0, 81), expected);
  // Context reuse must derive each subkey from the original key, including
  // after a failed authentication and changes to either half of the nonce.
  for (const at of [0, nonce.length - 1, 0]) {
    nonce[at] ^= 0x81;
    const fresh = factory(key, { backend, modules: scalarModules, capacity: 65 });
    fresh.encrypt(nonce, input, expected); ctx.encrypt(nonce, input, out);
    assert.deepEqual(out, expected); fresh.destroy();
    out[80] ^= 1; assert.equal(ctx.decrypt(nonce, out, input), -1);
  }
  // The nonce may occupy the beginning of the caller's destination.
  ctx.encrypt(nonce, input, expected); out.set(nonce);
  ctx.encrypt(out.subarray(0, nonce.length), input, out);
  assert.deepEqual(out, expected);
  ctx.destroy();
}
assert.throws(() => lib.createChaCha20(new Uint8Array(16)), /key/);
assert.throws(() => lib.createChaCha20(new Uint8Array(32), { backend: 'wasm' }), /modules/);
assert.throws(() => lib.createChaCha20(new Uint8Array(32), { backend: 'wasm', modules: { chacha: new Uint8Array(4097) } }), /size/);
assert.throws(() => lib.createChaCha20(new Uint8Array(32), { backend: 'wasm', modules: { chachaSimd: new Uint8Array(4097) } }), /size/);
assert.throws(() => lib.createChaCha20(new Uint8Array(32), { backend: 'wasm', modules } ), /exactly one/);
assert.throws(() => lib.createXChaCha20(new Uint8Array(32), { backend: 'wasm', modules } ), /exactly one/);
assert.throws(() => lib.createChaCha20(new Uint8Array(32), { backend: 'wasm', modules: { chachaSimd: new Uint8Array([0]) } }));
assert.throws(() => lib.createChaCha20(new Uint8Array(32), {
  backend: 'wasm', modules: { chachaSimd: new Uint8Array([0]) }
}));
for (const capacity of [-1, 15, NaN, Infinity, 0x80000000]) assert.throws(() => lib.createChaCha20(new Uint8Array(32), { capacity }), /capacity/);

// Independent integer-polynomial oracle probes Poly1305 reduction and carries.
const { chachaJS } = createRequire(import.meta.url)('../src/chacha-js.js');
const prime = (1n << 130n) - 5n, clamp = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
function little(b) { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; }
let boundaryChecks = 0, finishChecks = 0;
for (const backend of ['js', 'js-es5', 'wasm']) {
  const memory = backend === 'wasm' ? new WebAssembly.Memory({ initial: 1, maximum: 1 }) : null;
  const imul = Math.imul;
  if (backend === 'js-es5') Math.imul = undefined;
  const javascript = memory ? null : chachaJS();
  const buffer = memory ? memory.buffer : javascript.bytes.buffer, b = new Uint8Array(buffer);
  let core;
  try { core = memory ? new WebAssembly.Instance(new WebAssembly.Module(modules.chacha), { e: { m: memory } }).exports : javascript; }
  finally { Math.imul = imul; }
  // Long all-ones cases exercise unsigned half-sum carries across repeated
  // reductions, as well as persistence across separate update calls.
  for (const keyByte of [0, 1, 0x7f, 0xff]) for (const messageByte of [0, 1, 0x80, 0xff]) for (const blocks of [0, 1, 2, 3, 31, 127, 1023]) {
    const key = new Uint8Array(32).fill(keyByte), msg = new Uint8Array(blocks * 16).fill(messageByte);
    let h = 0n, r = little(key.subarray(0, 16)) & clamp;
    for (let p = 0; p < msg.length; p += 16) h = ((h + little(msg.subarray(p, p + 16)) + (1n << 128n)) * r) % prime;
    let tag = (h + little(key.subarray(16))) & ((1n << 128n) - 1n);
    b.set(key, 64); core.k(); b.set(msg, 256);
    // Split at a block boundary to exercise state persistence.
    const first = Math.min(msg.length, 16); core.u(256, first); core.u(256 + first, msg.length - first); core.f();
    assert.equal(little(b.subarray(176, 192)), tag, backend + ' polynomial reduction');
  }
  // Mixed key/message words exercise carries that repeated-byte fixtures miss.
  // Split updates at different block boundaries to check persistent state.
  let seed = 0x4b1d93a7;
  function randomBytes(n) {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      out[i] = seed >>> 24;
    }
    return out;
  }
  for (let trial = 0; trial < 48; trial++) {
    const key = randomBytes(32), msg = randomBytes(16 * [1, 2, 3, 17, 257][trial % 5]);
    const r = little(key.subarray(0, 16)) & clamp;
    let h = 0n;
    for (let p = 0; p < msg.length; p += 16)
      h = ((h + little(msg.subarray(p, p + 16)) + (1n << 128n)) * r) % prime;
    b.set(key, 64); core.k(); b.set(msg, 256);
    for (let p = 0; p < msg.length;) {
      const n = Math.min(msg.length - p, 16 * (1 + trial % 11));
      core.u(256 + p, n); p += n;
    }
    core.f();
    assert.equal(little(b.subarray(176, 192)),
      (h + little(key.subarray(16))) & ((1n << 128n) - 1n), backend + ' mixed polynomial');
  }
  const words = new Uint32Array(buffer), width = memory ? 32n : 13n;
  const count = memory ? 5 : 10, mask = (1n << width) - 1n;
  // Exercise the JS accumulator invariant at its boundary, including a loose
  // 14-bit second limb. Compare every update with the independent polynomial,
  // using both full and partial blocks and the ES5 multiplication fallback.
  if (!memory) for (const partial of [false, true]) for (const keyByte of [255, 127, 1])
    for (const top of [0, 4095, 8191]) for (const second of [8191, 8274, 16383]) {
      const key = new Uint8Array(32).fill(keyByte), r = little(key.subarray(0, 16)) & clamp;
      b.set(key, 64); core.k(); words.fill(8191, 34, 44); words[35] = second; words[43] = top;
      let h = 0n;
      for (let i = 9; i >= 0; i--) h = (h << 13n) + BigInt(words[34 + i]);
      for (let block = 0; block < 8; block++) {
        b.fill(block % 2 ? 128 : 255, 256, 272);
        h = ((h + little(b.subarray(256, 272)) + (partial ? 0n : 1n << 128n)) * r) % prime;
        core.u(256, 16, partial);
        let actual = 0n;
        for (let i = 9; i >= 0; i--) actual = (actual << 13n) + BigInt(words[34 + i]);
        assert.equal(actual % prime, h, backend + ' boundary polynomial');
        for (let i = 0; i < 10; i++) assert(words[34 + i] <= (i === 1 ? 16383 : 8191), 'accumulator bound');
        boundaryChecks++;
      }
      core.f();
      assert.equal(little(b.subarray(176, 192)),
        (h + little(key.subarray(16))) & ((1n << 128n) - 1n), backend + ' boundary tag');
    }
  // Probe canonical reduction and carries across each 32-bit tag word.
  const finishValues = [0n, 1n, prime - 1n, prime, prime + 1n, prime + 5n, prime + 25n];
  for (const bits of [32n, 64n, 96n, 128n])
    for (const delta of [-1n, 0n, 1n]) finishValues.push((1n << bits) + delta);
  const tagMask = (1n << 128n) - 1n;
  for (const value of finishValues) for (const pad of [0n, 1n, 0x100000001n, tagMask]) {
    b.fill(0); let remaining = value;
    for (let i = 0; i < count; i++) {
      words[34 + i] = Number(i === count - 1 ? remaining : remaining & mask); remaining >>= width;
    }
    for (let i = 0; i < 16; i++) b[80 + i] = Number((pad >> BigInt(8 * i)) & 255n);
    core.f();
    assert.equal(little(b.subarray(176, 192)), (value % prime + pad) & tagMask, backend + ' final carry');
    finishChecks++;
  }
}
// Some engines expose this newer WebCrypto algorithm; do not invent an oracle
// where the engine lacks it. Node crypto and the RFC vectors always run above.
let subtleChecks = 0;
try {
  const v = vectors[10], key = await webcrypto.subtle.importKey('raw', new Uint8Array(v.key), 'ChaCha20-Poly1305', false, ['encrypt']);
  const result = await webcrypto.subtle.encrypt({ name: 'ChaCha20-Poly1305', iv: new Uint8Array(v.nonce), additionalData: new Uint8Array(v.aad) }, key, new Uint8Array(v.input));
  assert.deepEqual(new Uint8Array(result), new Uint8Array(v.sealed)); subtleChecks++;
} catch (error) { if (error.name !== 'NotSupportedError') throw error; }
console.log(`ChaCha20/Poly1305: ${checks} API checks; XChaCha20/Poly1305: ${extendedChecks}; exact SIMD-only: ${exactChecks} and ${exactExtendedChecks}; polynomial checks, ${boundaryChecks} boundary states and ${finishChecks} final carries including ES5 multiplication; ${subtleChecks} supported SubtleCrypto comparisons`);
