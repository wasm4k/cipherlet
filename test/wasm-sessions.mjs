// Differential and ownership tests for mode/direction-specific Wasm setup.
import assert from 'node:assert/strict';
import { createCipheriv, webcrypto } from 'node:crypto';
import { createAESCipher, createAESDecipher } from '../src/aes-wasm-session.js';
import { createChaCha20Xor } from '../src/chacha20-wasm-xor.js';
import { createXChaCha20Xor } from '../src/xchacha20-wasm-xor.js';
import { loadModules, loadAESModeModules, loadChaChaModules } from '../tools/modules.mjs';
import { aesModeVectors } from './aes-modes-vectors.mjs';
import { chachaVectors } from './chacha-vectors.mjs';

const build = process.env.CRYPTO4K_BUILD_DIR;
const aes = loadModules(build), aesSingle = loadAESModeModules(build), chacha = loadChaChaModules(build);
const forward = ['aes'], inverse = ['aes', 'inverse'], counter = ['aes', 'ctr'], gcm = [...counter, 'ghash'];
const kernels = {
  ctr: { encrypt: counter, decrypt: counter, encryptSimd: 'ctrSimd', decryptSimd: 'ctrSimd' },
  ccm: { encrypt: counter, decrypt: counter, encryptSimd: 'ctrSimd', decryptSimd: 'ctrSimd' },
  gcm: { encrypt: gcm, decrypt: gcm, encryptSimd: 'ctrSimd', decryptSimd: 'ctrSimd' },
  cbc: { encrypt: forward, decrypt: inverse, decryptSimd: 'inverseSimd' },
  kw: { encrypt: forward, decrypt: inverse }, kwp: { encrypt: forward, decrypt: inverse },
  xts: { encrypt: forward, decrypt: inverse, encryptSimd: 'forwardSimd', decryptSimd: 'inverseSimd' }
};
const pick = (names, files) => Object.fromEntries(names.map(name => [name, files[name]]));
function exact(binaries, pages) {
  const memory = new WebAssembly.Memory({ initial: pages, maximum: pages }), slot = { memory };
  for (const [name, binary] of Object.entries(binaries)) {
    slot[name] = new WebAssembly.Instance(new WebAssembly.Module(binary), { e: { m: memory } });
  }
  return slot;
}
function nativeCTR(key, iv, input, bits) {
  const mask = (1n << BigInt(bits)) - 1n;
  const initial = BigInt('0x' + Buffer.from(iv).toString('hex'));
  const output = new Uint8Array(input.length);
  for (let offset = 0; offset < input.length; offset += 16) {
    const value = (initial & ~mask) | ((initial + BigInt(offset / 16)) & mask);
    const block = Buffer.from(value.toString(16).padStart(32, '0'), 'hex');
    const cipher = createCipheriv('aes-' + key.length * 8 + '-ecb', key, null);
    cipher.setAutoPadding(false);
    const stream = cipher.update(block);
    for (let i = 0; i < Math.min(16, input.length - offset); i++) output[offset + i] = input[offset + i] ^ stream[i];
  }
  return output;
}

const fixtures = aesModeVectors();
for (const mode of ['ctr', 'cbc', 'gcm']) for (const length of [16, 24, 32]) {
  const key = Buffer.alloc(length, 13), nonce = Buffer.alloc(mode === 'gcm' ? 12 : 16, 23);
  const aad = Buffer.alloc(32, 55), input = Buffer.alloc(4099, 71);
  const native = createCipheriv('aes-' + length * 8 + '-' + mode, key, nonce);
  if (mode === 'gcm') native.setAAD(aad);
  const chunks = [native.update(input), native.final()];
  if (mode === 'gcm') chunks.push(native.getAuthTag());
  const cipher = Buffer.concat(chunks);
  const name = 'AES-' + mode.toUpperCase(), imported = await webcrypto.subtle.importKey('raw', key, name, false, ['encrypt']);
  const algorithm = mode === 'ctr' ? { name, counter: nonce, length: 128 } : { name, iv: nonce, additionalData: aad };
  assert.deepEqual(cipher, Buffer.from(await webcrypto.subtle.encrypt(algorithm, imported, input)));
  fixtures.push({ mode, key, nonce, aad, input, cipher });
}

function checkAES(mode, direction, accelerated, supplied) {
  const spec = kernels[mode], optional = spec[direction + 'Simd'];
  const active = spec[direction].slice();
  if (accelerated && optional && aes[optional]) active.push(optional);
  const binaries = pick(active, aes), pages = mode === 'gcm' ? 2 : 1;
  const target = supplied === 'instances' ? exact(binaries, pages) : binaries;
  // Even probing an optional accelerator for the wrong operation is a failure.
  const allowed = new Set(['memory', ...active, optional]);
  const source = new Proxy(target, { get(object, name) {
    assert(allowed.has(name), 'unexpected kernel lookup: ' + String(name));
    return object[name];
  } });
  const encrypting = direction === 'encrypt', open = encrypting ? createAESCipher : createAESDecipher;
  let checked = 0;
  for (const v of fixtures.filter(v => v.mode === mode)) {
    const key = Uint8Array.from(v.key), iv = Uint8Array.from(v.nonce || v.tweak || []), aad = Uint8Array.from(v.aad || []);
    const input = Uint8Array.from(encrypting ? v.input : v.cipher), expected = Uint8Array.from(encrypting ? v.cipher : v.input);
    const ctx = open(mode, key, { [supplied]: source, capacity: Math.max(65536, input.length, expected.length) });
    assert.equal(ctx.simd, active.includes(optional));
    assert.equal(ctx[encrypting ? 'decrypt' : 'encrypt'], undefined);
    const output = new Uint8Array(Math.max(input.length, expected.length) + 16).fill(73);
    function run() {
      if (mode === 'kw' || mode === 'kwp') return ctx[direction](input, output);
      if (mode === 'ccm' || mode === 'gcm') return ctx[direction](iv, input, output, aad, v.tagLength);
      return ctx[direction](iv, input, output);
    }
    assert.equal(run(), expected.length);
    assert.deepEqual(output.subarray(0, expected.length), expected);
    assert(output.subarray(expected.length).every(byte => byte === 73));
    ctx.destroy(); ctx.destroy();
    assert.throws(run, /destroyed/);
    if (target.memory) assert(new Uint8Array(target.memory.buffer).every(byte => byte === 0));
    checked++;
  }
  return checked;
}
let checked = 0;
for (const mode of Object.keys(kernels)) for (const direction of ['encrypt', 'decrypt']) {
  for (const accelerated of [false, true]) for (const supplied of ['modules', 'instances']) {
    checked += checkAES(mode, direction, accelerated, supplied);
  }
}

const singleKernel = (mode, direction) => {
  if (mode === 'ctr') return aesSingle.aesCtr;
  if (mode === 'gcm') return aesSingle.aesGcm;
  if ((mode === 'cbc' || mode === 'kw' || mode === 'kwp') && direction === 'decrypt') return aesSingle.aesInverse;
  if (mode === 'cbc' || mode === 'kw' || mode === 'kwp') return aes.aes;
  throw new Error('no single AES kernel for ' + mode);
};
const singleFixtures = [...fixtures.filter(row => ['ctr', 'cbc', 'gcm'].includes(row.mode)),
  ...aesModeVectors().filter(row => row.mode === 'kw' || row.mode === 'kwp')];
let singleChecks = 0;
for (const supplied of ['modules', 'instances']) {
  for (const direction of ['encrypt', 'decrypt']) for (const mode of ['ctr', 'cbc', 'gcm', 'kw', 'kwp']) {
    const rows = singleFixtures.filter(row => row.mode === mode);
    for (const row of rows) {
      const key = Uint8Array.from(row.key), nonce = Uint8Array.from(row.nonce || []);
      const aad = Uint8Array.from(row.aad || []), encrypting = direction === 'encrypt';
      const input = Uint8Array.from(encrypting ? row.input : row.cipher);
      const expected = Uint8Array.from(encrypting ? row.cipher : row.input);
      const binary = singleKernel(mode, direction), pages = mode === 'gcm' ? 2 : 1;
      const target = supplied === 'modules' ? { kernel: binary } : exact({ kernel: binary }, pages);
      const open = encrypting ? createAESCipher : createAESDecipher;
      const ctx = open(mode, key, { [supplied]: target, capacity: Math.max(65536, input.length) });
      assert.equal(ctx.simd, false);
      const output = new Uint8Array(Math.max(input.length, expected.length) + 8).fill(73);
      let written;
      if (mode === 'kw' || mode === 'kwp') written = ctx[direction](input, output);
      else if (mode === 'gcm') written = ctx[direction](nonce, input, output, aad, row.tagLength);
      else if (mode === 'ctr') written = ctx[direction](nonce, input, output, 128);
      else written = ctx[direction](nonce, input, output);
      assert.equal(written, expected.length, mode + ' ' + direction + ' one-file length');
      assert.deepEqual(output.subarray(0, written), expected, mode + ' ' + direction + ' one-file bytes');
      assert(output.subarray(written).every(byte => byte === 73), 'one-file output suffix');
      ctx.destroy();
      if (target.memory) assert(new Uint8Array(target.memory.buffer).every(byte => byte === 0));
      singleChecks++;
    }
  }
}
let counterChecks = 0;
for (const keyLength of [16, 24, 32]) {
  const key = new Uint8Array(keyLength).fill(37);
  const ctx = createAESCipher('ctr', key, { modules: { kernel: aesSingle.aesCtr } });
  for (const [bits, blocks] of [[1, 2], [7, 128], [8, 256], [31, 17], [32, 17], [64, 17], [128, 17]]) {
    const iv = new Uint8Array(16).fill(255); iv[0] = 0xa9;
    const input = Uint8Array.from({ length: blocks * 16 - 3 }, (_, i) => i * 31 + 9);
    const output = new Uint8Array(input.length + 4).fill(73);
    const expected = nativeCTR(key, iv, input, bits);
    assert.equal(ctx.encrypt(iv, input, output, bits), input.length);
    assert.deepEqual(output.subarray(0, input.length), expected, 'one-file CTR boundary ' + bits);
    assert(output.subarray(input.length).every(byte => byte === 73));
    const algorithm = { name: 'AES-CTR', counter: iv, length: bits };
    const imported = await webcrypto.subtle.importKey('raw', key, 'AES-CTR', false, ['encrypt']);
    assert.deepEqual(output.subarray(0, input.length), new Uint8Array(await webcrypto.subtle.encrypt(algorithm, imported, input)));
    counterChecks += 2;
  }
  const iv = new Uint8Array(16).fill(255); iv[0] = 0xa9;
  const input = Uint8Array.from({ length: 4093 }, (_, i) => i * 19 + 3), expected = nativeCTR(key, iv, input, 8);
  const alias = new Uint8Array(input.length + 1); alias.set(input);
  assert.equal(ctx.encrypt(iv, alias.subarray(0, input.length), alias.subarray(1), 8), input.length);
  assert.deepEqual(alias.subarray(1), expected, 'one-file CTR overlapping output');
  assert.throws(() => ctx.encrypt(iv, new Uint8Array(33), new Uint8Array(33), 1), /counter/);
  ctx.destroy(); counterChecks += 2;
}
for (const supplied of ['modules', 'instances']) for (const keyLength of [16, 24, 32]) {
  const key = new Uint8Array(keyLength).fill(37);
  const target = supplied === 'modules' ? { kernel: aesSingle.aesCtrSimd } :
    exact({ kernel: aesSingle.aesCtrSimd }, 1);
  const ctx = createAESCipher('ctr', key, { [supplied]: target, capacity: 8192 });
  assert.equal(ctx.simd, true, 'exact CTR SIMD selection');
  for (const [bits, blocks] of [[1, 2], [7, 128], [8, 256], [31, 17], [32, 17], [64, 17], [128, 17]]) {
    const iv = new Uint8Array(16).fill(255); iv[0] = 0xa9;
    const input = Uint8Array.from({ length: blocks * 16 - 3 }, (_, i) => i * 31 + 9);
    const output = new Uint8Array(input.length + 4).fill(73);
    const expected = nativeCTR(key, iv, input, bits);
    assert.equal(ctx.encrypt(iv, input, output, bits), input.length);
    assert.deepEqual(output.subarray(0, input.length), expected, 'exact CTR SIMD boundary ' + bits);
    assert(output.subarray(input.length).every(byte => byte === 73));
    const algorithm = { name: 'AES-CTR', counter: iv, length: bits };
    const imported = await webcrypto.subtle.importKey('raw', key, 'AES-CTR', false, ['encrypt']);
    assert.deepEqual(output.subarray(0, input.length), new Uint8Array(await webcrypto.subtle.encrypt(algorithm, imported, input)));
    counterChecks += 2;
  }
  const iv = new Uint8Array(16).fill(255); iv[0] = 0xa9;
  const input = Uint8Array.from({ length: 4093 }, (_, i) => i * 19 + 3);
  const expected = nativeCTR(key, iv, input, 8), alias = new Uint8Array(input.length + 1);
  alias.set(input);
  assert.equal(ctx.encrypt(iv, alias.subarray(0, input.length), alias.subarray(1), 8), input.length);
  assert.deepEqual(alias.subarray(1), expected, 'exact CTR SIMD overlapping output');
  ctx.destroy(); counterChecks++;
  if (target.memory) assert(new Uint8Array(target.memory.buffer).every(byte => byte === 0));
}
const singleTestKey = new Uint8Array(32);
const invalidKernel = new Uint8Array([0, 17]);
assert.throws(() => createAESCipher('ctr', singleTestKey, { modules: { kernel: invalidKernel } }));
assert.throws(() => createAESCipher('ccm', singleTestKey, { modules: { kernel: aesSingle.aesCtr } }), /unavailable/);

const key = new Uint8Array(32).fill(43), nonce = new Uint8Array(12);
const raw = new Uint8Array(65537).fill(27), oracle = createCipheriv('chacha20', key, new Uint8Array(16));
const expected = new Uint8Array(Buffer.concat([oracle.update(raw), oracle.final()]));
for (const field of Object.keys(chacha)) for (const supplied of ['modules', 'instances']) {
  const binaries = pick([field], chacha), target = supplied === 'modules' ? binaries : exact(binaries, 1);
  const ctx = createChaCha20Xor(key, { [supplied]: target, capacity: raw.length });
  assert.equal(ctx.simd, field === 'chachaSimd');
  assert.equal(ctx.encrypt, undefined);
  for (const n of [1, 63, 64, 255, 256, 257, 65537]) {
    const alias = new Uint8Array(n + 3);
    alias.set(raw.subarray(0, n));
    assert.equal(ctx.xor(nonce, alias.subarray(0, n), alias.subarray(1)), n);
    assert.deepEqual(alias.subarray(1, n + 1), expected.subarray(0, n));
  }
  assert.throws(() => ctx.xor(nonce, raw, new Uint8Array(raw.length), 0xffffffff), /counter/);
  ctx.destroy();
  if (target.memory) assert(new Uint8Array(target.memory.buffer).every(byte => byte === 0));
}
const invalid = new Uint8Array([0, 17]);
assert.throws(() => createChaCha20Xor(key, { modules: { chachaSimd: invalid } }), /supported/);
const fallback = createChaCha20Xor(key, { modules: { chachaSimd: invalid, chacha: chacha.chacha } });
assert.equal(fallback.simd, false);
fallback.destroy();
if (chacha.chachaSimd) {
  const modules = { chachaSimd: chacha.chachaSimd, get chacha() { throw Error('unused fallback'); } };
  const single = createChaCha20Xor(key, { modules });
  assert(single.simd);
  single.destroy();
}
const xVectors = chachaVectors(true).filter(row => [0, 1, 63, 64, 255, 256, 257, 4096, 65537].includes(row.input.length));
for (const field of Object.keys(chacha)) for (const supplied of ['modules', 'instances']) {
  const binaries = pick([field], chacha), target = supplied === 'modules' ? binaries : exact(binaries, 1);
  for (const row of xVectors) {
    const ctx = createXChaCha20Xor(Uint8Array.from(row.key), {
      [supplied]: target, capacity: Math.max(16, row.input.length)
    });
    assert.equal(ctx.simd, field === 'chachaSimd');
    const nonce = Uint8Array.from(row.nonce), input = Uint8Array.from(row.input);
    const output = new Uint8Array(input.length + 1).fill(91);
    assert.equal(ctx.xor(nonce, input, output, row.counter), input.length);
    assert.deepEqual(output.subarray(0, input.length), Uint8Array.from(row.xor));
    assert.equal(output[input.length], 91);
    if (input.length === 257) {
      const alias = new Uint8Array(input.length + 2);
      alias.set(input);
      assert.equal(ctx.xor(nonce, alias.subarray(0, input.length), alias.subarray(1), row.counter), input.length);
      assert.deepEqual(alias.subarray(1, input.length + 1), Uint8Array.from(row.xor));
    }
    ctx.destroy();
    if (target.memory) assert(new Uint8Array(target.memory.buffer).every(byte => byte === 0));
  }
}
assert.throws(() => createXChaCha20Xor(key, { modules: { chachaSimd: invalid } }), /supported/);
const xFallback = createXChaCha20Xor(key, { modules: { chachaSimd: invalid, chacha: chacha.chacha } });
assert.equal(xFallback.simd, false);
assert.throws(() => xFallback.xor(xVectors[0].nonce, new Uint8Array(65), new Uint8Array(65), 0xffffffff), /counter/);
assert.throws(() => xFallback.xor(new Uint8Array(12), new Uint8Array(0), new Uint8Array(0)), /nonce length/);
xFallback.destroy();
if (chacha.chachaSimd) {
  const modules = { chachaSimd: chacha.chachaSimd, get chacha() { throw Error('unused XChaCha fallback'); } };
  const single = createXChaCha20Xor(key, { modules });
  assert(single.simd);
  single.destroy();
}
assert.throws(() => createAESCipher('bad', key, { modules: {} }), /unknown/);
console.log('Directional Wasm sessions:', checked, 'split AES cases and', singleChecks,
  'single-kernel AES cases;', counterChecks, 'single-kernel CTR edge checks; module selection, caller-owned memory erasure, raw ChaCha/XChaCha and fallback passed');
