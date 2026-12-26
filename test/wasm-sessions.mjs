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
if (aesSingle.aesGcmSimd) for (const supplied of ['modules', 'instances']) for (const direction of ['encrypt', 'decrypt'])
  for (const row of fixtures.filter(row => row.mode === 'gcm')) {
    const encrypting = direction === 'encrypt', binary = aesSingle.aesGcmSimd;
    const key = Uint8Array.from(row.key), iv = Uint8Array.from(row.nonce);
    const aad = Uint8Array.from(row.aad), input = Uint8Array.from(encrypting ? row.input : row.cipher);
    const expected = Uint8Array.from(encrypting ? row.cipher : row.input);
    const pair = { kernel: aesSingle.aesGcm, kernelSimd: binary };
    const binaryTarget = supplied === 'modules' ? pair : exact(pair, 2);
    const allowed = new Set(supplied === 'modules' ? ['kernel', 'kernelSimd'] : ['kernel', 'kernelSimd', 'memory']);
    const target = new Proxy(binaryTarget, { get(object, name) {
      assert(allowed.has(name), 'unexpected exact AES-GCM SIMD lookup: ' + String(name));
      return object[name];
    } });
    const open = encrypting ? createAESCipher : createAESDecipher;
    const ctx = open('gcm', key, { [supplied]: target, capacity: Math.max(65536, input.length) });
    assert.equal(ctx.simd, true, 'exact AES-GCM SIMD selection');
    assert.equal(ctx[encrypting ? 'decrypt' : 'encrypt'], undefined, 'exact AES-GCM direction only');
    const output = new Uint8Array(expected.length + 8).fill(73);
    assert.equal(ctx[direction](iv, input, output, aad), expected.length, 'exact AES-GCM length');
    assert.deepEqual(output.subarray(0, expected.length), expected, 'exact AES-GCM bytes');
    assert(output.subarray(expected.length).every(byte => byte === 73), 'exact AES-GCM output suffix');
    if (!encrypting) {
      const tampered = Uint8Array.from(input); tampered[tampered.length - 1] ^= 1;
      output.fill(73);
      assert.equal(ctx.decrypt(iv, tampered, output, aad), -1, 'exact AES-GCM tamper rejected');
      assert(output.every(byte => byte === 73), 'exact AES-GCM exposes no unauthenticated plaintext');
    }
    ctx.destroy(); ctx.destroy();
    assert.throws(() => ctx[direction](iv, input, output, aad), /destroyed/);
    if (binaryTarget.memory) assert(new Uint8Array(binaryTarget.memory.buffer).every(byte => byte === 0));
    singleChecks++;
  }
for (const keyLength of [16, 24, 32]) {
  const key = Uint8Array.from({ length: keyLength }, (_, index) => index * 29 + 7);
  const iv = new Uint8Array(12).fill(23), aad = Uint8Array.from({ length: 23 }, (_, index) => index * 7 + 1);
  const ctx = createAESCipher('gcm', key, {
    modules: { kernel: aesSingle.aesGcm, kernelSimd: aesSingle.aesGcmSimd }, capacity: 65536
  });
  for (const length of [64, 96, 112, 4096, 64]) {
    const input = Uint8Array.from({ length }, (_, index) => index * 13 + 5);
    const native = createCipheriv('aes-' + keyLength * 8 + '-gcm', key, iv);
    native.setAAD(aad);
    const expected = Uint8Array.from(Buffer.concat([native.update(input), native.final(), native.getAuthTag()]));
    const output = new Uint8Array(expected.length);
    assert.equal(ctx.encrypt(iv, input, output, aad), expected.length, 'exact GCM SIMD short length');
    assert.deepEqual(output, expected, 'exact GCM SIMD short bytes');
    singleChecks++;
  }
  ctx.destroy();
}
if (aes.inverseSimd) for (const supplied of ['modules', 'instances']) {
  const binary = aes.inverseSimd;
  for (const keyLength of [16, 24, 32]) {
    const key = Uint8Array.from({ length: keyLength }, (_, index) => index * 29 + 11);
    const iv = Uint8Array.from({ length: 16 }, (_, index) => index * 13 + 7);
    for (const length of [0, 1, 15, 16, 17, 127, 128, 129, 255, 256, 257, 511, 512,
      4096, 16384, 53216, 53232, 53248, 59984]) {
      const input = Uint8Array.from({ length }, (_, index) => index * 37 + length);
      const native = createCipheriv('aes-' + keyLength * 8 + '-cbc', key, iv);
      const ciphertext = Buffer.concat([native.update(input), native.final()]);
      const pair = { kernel: aesSingle.aesInverse, kernelSimd: binary };
      const target = supplied === 'modules' ? pair : exact(pair, 1);
      const allowed = new Set(supplied === 'modules' ? ['kernel', 'kernelSimd'] : ['kernel', 'kernelSimd', 'memory']);
      const exactTarget = new Proxy(target, { get(object, name) {
        assert(allowed.has(name), 'unexpected exact CBC SIMD lookup: ' + String(name));
        return object[name];
      } });
      const ctx = createAESDecipher('cbc', key, { [supplied]: exactTarget, capacity: 65536 });
      assert.equal(ctx.simd, true, 'exact CBC SIMD selection');
      const output = new Uint8Array(ciphertext.length + 8).fill(73);
      assert.equal(ctx.decrypt(iv, ciphertext, output), length, 'exact CBC SIMD length');
      assert.deepEqual(output.subarray(0, length), input, 'exact CBC SIMD plaintext');
      assert(output.subarray(length).every(byte => byte === 73), 'exact CBC SIMD output suffix');
      ctx.destroy();
      if (target.memory) assert(new Uint8Array(target.memory.buffer).every(byte => byte === 0));
      singleChecks++;
    }
  }

  const aliasKey = new Uint8Array(16).fill(7), aliasIv = new Uint8Array(16).fill(9);
  const aliasInput = Uint8Array.from({ length: 4097 }, (_, index) => index * 11);
  const aliasCipher = createCipheriv('aes-128-cbc', aliasKey, aliasIv);
  const aliasCiphertext = Buffer.concat([aliasCipher.update(aliasInput), aliasCipher.final()]);
  const aliasStorage = Uint8Array.from(aliasCiphertext);
  const aliasPair = { kernel: aesSingle.aesInverse, kernelSimd: binary };
  const aliasTarget = supplied === 'modules' ? aliasPair : exact(aliasPair, 1);
  const aliasCtx = createAESDecipher('cbc', aliasKey, {
    [supplied]: aliasTarget, capacity: 65536
  });
  assert.equal(aliasCtx.decrypt(aliasIv, aliasStorage, aliasStorage), aliasInput.length,
    'exact CBC SIMD in-place length');
  assert.deepEqual(aliasStorage.subarray(0, aliasInput.length), aliasInput,
    'exact CBC SIMD in-place plaintext');
  aliasCtx.destroy();
  if (aliasTarget.memory) assert(new Uint8Array(aliasTarget.memory.buffer).every(byte => byte === 0));
  singleChecks++;

  const key = new Uint8Array(16), iv = new Uint8Array(16);
  const invalid = createCipheriv('aes-128-cbc', key, iv);
  invalid.setAutoPadding(false);
  const invalidCiphertext = invalid.update(new Uint8Array(16));
  const pair = { kernel: aesSingle.aesInverse, kernelSimd: binary };
  const target = supplied === 'modules' ? pair : exact(pair, 1);
  const ctx = createAESDecipher('cbc', key, { [supplied]: target, capacity: 65536 });
  const untouched = new Uint8Array(16).fill(73);
  assert.equal(ctx.decrypt(iv, invalidCiphertext, untouched), -1, 'exact CBC SIMD rejects bad padding');
  assert(untouched.every(byte => byte === 73), 'exact CBC SIMD leaves output untouched on bad padding');
  ctx.destroy();
  if (target.memory) assert(new Uint8Array(target.memory.buffer).every(byte => byte === 0));
  singleChecks++;
}
const exactXtsFixtures = fixtures.filter(row => row.mode === 'xts');
for (const candidate of [
  { direction: 'encrypt', binary: aesSingle.aesXtsForward, simd: false },
  { direction: 'decrypt', binary: aesSingle.aesXtsDecrypt, simd: false },
])
  for (const supplied of ['modules', 'instances']) {
  assert(candidate.binary, 'missing exact XTS ' + candidate.direction + ' candidate');
  for (const row of exactXtsFixtures) {
    const key = Uint8Array.from(row.key), tweak = Uint8Array.from(row.nonce);
    const encrypting = candidate.direction === 'encrypt';
    const input = Uint8Array.from(encrypting ? row.input : row.cipher);
    const expected = Uint8Array.from(encrypting ? row.cipher : row.input);
    const binaryTarget = supplied === 'modules' ? { kernel: candidate.binary } :
      exact({ kernel: candidate.binary }, 1);
    const allowed = new Set(supplied === 'modules' ? ['kernel', 'kernelSimd'] : ['kernel', 'kernelSimd', 'memory']);
    const target = new Proxy(binaryTarget, { get(object, name) {
      assert(allowed.has(name), 'unexpected exact XTS lookup: ' + String(name));
      return object[name];
    } });
    const open = encrypting ? createAESCipher : createAESDecipher;
    const ctx = open('xts', key, { [supplied]: target, capacity: Math.max(65536, input.length) });
    assert.equal(ctx.capacity, Math.max(65536, input.length));
    assert.equal(ctx.simd, candidate.simd, 'exact XTS selected kernel SIMD report');
    assert.equal(ctx[encrypting ? 'decrypt' : 'encrypt'], undefined, 'exact XTS direction only');
    const output = new Uint8Array(input.length + 8).fill(73);
    assert.equal(ctx[candidate.direction](tweak, input, output), expected.length, 'exact XTS output length');
    assert.deepEqual(output.subarray(0, expected.length), expected,
      'exact XTS bytes: ' + candidate.direction + ' ' + supplied + ' ' + input.length + ' bytes');
    assert(output.subarray(expected.length).every(byte => byte === 73), 'exact XTS output suffix');

    if (input.length === 257) {
      const overlap = new Uint8Array(input.length + 1);
      overlap.set(encrypting ? row.input : row.cipher);
      assert.equal(ctx[candidate.direction](tweak, overlap.subarray(0, input.length),
        overlap.subarray(1)), expected.length, 'exact XTS overlapping output length');
      assert.deepEqual(overlap.subarray(1), expected, 'exact XTS overlapping output');
    }

    ctx.destroy();
    assert.throws(() => ctx[candidate.direction](tweak, input, output), /destroyed/);
    if (binaryTarget.memory) {
      const workspace = new Uint8Array(binaryTarget.memory.buffer);
      assert(workspace.every(byte => byte === 0));
      workspace[0] = 73;
      ctx.destroy();
      assert.equal(workspace[0], 73, 'destroyed XTS session no longer owns the workspace');
    }
    singleChecks++;
  }
}
const invalidCapacityXtsKey = new Uint8Array(32); invalidCapacityXtsKey[16] = 1;
assert.throws(() => createAESCipher('xts', invalidCapacityXtsKey, {
  modules: { kernel: aesSingle.aesXtsForward }, capacity: 16777217
}), /capacity/);
assert.throws(() => createAESDecipher('xts', invalidCapacityXtsKey, {
  modules: { kernel: aesSingle.aesCtr }, capacity: 32
}), /AES-XTS decryption kernel/);
assert.throws(() => createAESCipher('xts', invalidCapacityXtsKey, {
  modules: { kernel: aes.aes }
}), /AES-XTS encryption kernel/);
const ccmPairs = fixtures.filter(row => row.mode === 'ccm' && (
  row.input.length === 17 && row.nonce.length === 12 && row.tagLength === 128 ||
  row.input.length === 17 && (row.nonce.length === 7 || row.nonce.length === 13) && row.tagLength === 128 ||
  [4097, 53249, 106513].includes(row.input.length) && row.nonce.length === 12 && row.tagLength === 128 ||
  row.input.length === 33 && row.aad.length === 65280 && row.nonce.length === 12 && row.tagLength === 128 ||
  row.input.length === 0 && row.nonce.length === 7 && row.tagLength === 32));
// The split CTR accelerator needs scalar edges. The standalone one handles its own edges.
const ccmSets = [{ aes: aes.aes, ctr: aes.ctr }, { aes: aes.aes, ctr: aesSingle.aesCtr }];
if (aes.ctrSimd) ccmSets.push({ aes: aes.aes, ctr: aes.ctr, ctrSimd: aes.ctrSimd });
if (aesSingle.aesCtrSimd) ccmSets.push({ aes: aes.aes, ctr: aesSingle.aesCtr, ctrSimd: aesSingle.aesCtrSimd });
for (const modules of ccmSets) for (const supplied of ['modules', 'instances'])
  for (const direction of ['encrypt', 'decrypt']) for (const row of ccmPairs) {
    const key = Uint8Array.from(row.key), nonce = Uint8Array.from(row.nonce);
    const aad = Uint8Array.from(row.aad || []), encrypting = direction === 'encrypt';
    const input = Uint8Array.from(encrypting ? row.input : row.cipher);
    const expected = Uint8Array.from(encrypting ? row.cipher : row.input);
    const rawTarget = supplied === 'modules' ? modules : exact(modules, 1);
    const allowed = new Set(supplied === 'modules' ? ['aes', 'ctr', 'ctrSimd'] : ['memory', 'aes', 'ctr', 'ctrSimd']);
    const target = new Proxy(rawTarget, { get(object, name) {
      assert(allowed.has(name), 'unexpected exact CCM lookup: ' + String(name));
      return object[name];
    } });
    const open = encrypting ? createAESCipher : createAESDecipher;
    const ctx = open('ccm', key, { [supplied]: target, capacity: Math.max(65536, input.length) });
    assert.equal(ctx.simd, !!modules.ctrSimd, 'CCM CTR selection');
    const output = new Uint8Array(Math.max(input.length, expected.length) + 8).fill(73);
    const written = ctx[direction](nonce, input, output, aad, row.tagLength);
    assert.equal(written, expected.length, 'CCM pair length');
    assert.deepEqual(output.subarray(0, written), expected, 'CCM pair bytes');
    assert(output.subarray(written).every(byte => byte === 73), 'CCM output suffix');
    if (!encrypting && row.input.length === 17) {
      const tampered = Uint8Array.from(input); tampered[tampered.length - 1] ^= 1;
      assert.throws(() => ctx.decrypt(nonce, tampered, new Uint8Array(input.length), aad, row.tagLength),
        /authentication/);
    }
    ctx.destroy();
    if (rawTarget.memory) assert(new Uint8Array(rawTarget.memory.buffer).every(byte => byte === 0));
    checked++;
  }
const ccmFallbackRow = ccmPairs.find(row => row.input.length === 17 && row.nonce.length === 12 && row.tagLength === 128);
if (ccmFallbackRow && aesSingle.aesCtrSimd) {
  const savedValidate = WebAssembly.validate;
  try {
    WebAssembly.validate = function () { return false; };
    const row = ccmFallbackRow, key = Uint8Array.from(row.key), nonce = Uint8Array.from(row.nonce);
    const input = Uint8Array.from(row.input), aad = Uint8Array.from(row.aad || []);
    const expected = Uint8Array.from(row.cipher);
    const ctx = createAESCipher('ccm', key, {
      modules: { aes: aes.aes, ctr: aesSingle.aesCtr, ctrSimd: aesSingle.aesCtrSimd }
    });
    const output = new Uint8Array(expected.length);
    assert.equal(ctx.simd, false, 'CCM selects scalar when SIMD validation fails');
    assert.equal(ctx.encrypt(nonce, input, output, aad, row.tagLength), expected.length);
    assert.deepEqual(output, expected, 'CCM scalar fallback ciphertext');
    ctx.destroy();
  } finally {
    WebAssembly.validate = savedValidate;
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
if (aesSingle.aesCtrSimd) for (const supplied of ['modules', 'instances']) for (const keyLength of [16, 24, 32]) {
  const key = new Uint8Array(keyLength).fill(37);
  const pair = { kernel: aesSingle.aesCtr, kernelSimd: aesSingle.aesCtrSimd };
  const target = supplied === 'modules' ? pair : exact(pair, 1);
  const ctx = createAESCipher('ctr', key, { [supplied]: target, capacity: 8192 });
  assert.equal(ctx.simd, true, 'exact CTR SIMD selection');
  const carry = new Uint8Array(16); carry[15] = 255;
  const crossing = new Uint8Array(33), carried = new Uint8Array(33);
  ctx.encrypt(carry, crossing, carried, 128);
  assert.deepEqual(carried, nativeCTR(key, carry, crossing, 128), 'short SIMD CTR byte carry');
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
// The caller-owned set determines the dispatch even when a different module map is present.
const splitInstances = exact(pick(counter, aes), 1);
const splitSession = createAESCipher('ctr', singleTestKey, {
  instances: splitInstances, modules: { kernel: aesSingle.aesCtr }
});
const counterIv = new Uint8Array(16), shortInput = new Uint8Array(33), shortOutput = new Uint8Array(33);
splitSession.encrypt(counterIv, shortInput, shortOutput);
assert.deepEqual(shortOutput, nativeCTR(singleTestKey, counterIv, shortInput, 128));
splitSession.destroy();
const invalidKernel = new Uint8Array([0, 17]);
assert.throws(() => createAESCipher('ctr', singleTestKey, { modules: { kernel: invalidKernel } }));
assert.throws(() => createAESCipher('ccm', singleTestKey, { modules: { kernel: aesSingle.aesCtr } }), /unavailable/);
assert.throws(() => createAESCipher('ccm', singleTestKey, { modules: { kernel: aes.aes } }), /unavailable/);

const key = new Uint8Array(32).fill(43), nonce = new Uint8Array(12);
const raw = new Uint8Array(65537).fill(27), oracle = createCipheriv('chacha20', key, new Uint8Array(16));
const expected = new Uint8Array(Buffer.concat([oracle.update(raw), oracle.final()]));
for (const field of Object.keys(chacha)) for (const supplied of ['modules', 'instances']) {
  const binaries = field === 'chacha' ? { chacha: chacha.chacha } : chacha;
  const target = supplied === 'modules' ? binaries : exact(binaries, 1);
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
const validate = WebAssembly.validate;
try {
  WebAssembly.validate = function () { return false; };
  const fallback = createChaCha20Xor(key, {
    modules: { chacha: chacha.chacha, chachaSimd: chacha.chachaSimd }
  });
  assert.equal(fallback.simd, false, 'raw ChaCha selects scalar when SIMD validation fails');
  fallback.destroy();
  const invalidFallback = createChaCha20Xor(key, { modules: { chacha: chacha.chacha, chachaSimd: invalid } });
  assert.equal(invalidFallback.simd, false, 'invalid optional SIMD falls back to scalar');
  invalidFallback.destroy();
} finally {
  WebAssembly.validate = validate;
}
if (chacha.chachaSimd) {
  var fallbackReads = 0;
  const modules = { chachaSimd: chacha.chachaSimd };
  Object.defineProperty(modules, 'chacha', { get() { fallbackReads++; return chacha.chacha; } });
  const single = createChaCha20Xor(key, { modules });
  assert(single.simd);
  assert.equal(fallbackReads, 0, 'supported raw ChaCha SIMD does not initialize scalar Wasm');
  single.destroy();
}
const xVectors = chachaVectors(true).filter(row => [0, 1, 63, 64, 255, 256, 257, 4096, 65281].includes(row.input.length));
assert(xVectors.some(row => row.input.length > 65280), 'Raw XChaCha20 must cross a stream window');
for (const field of Object.keys(chacha)) for (const supplied of ['modules', 'instances']) {
  const binaries = field === 'chacha' ? { chacha: chacha.chacha } : chacha;
  const target = supplied === 'modules' ? binaries : exact(binaries, 1);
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
try {
  WebAssembly.validate = function () { return false; };
  const fallback = createXChaCha20Xor(key, {
    modules: { chacha: chacha.chacha, chachaSimd: chacha.chachaSimd }
  });
  assert.equal(fallback.simd, false, 'raw XChaCha selects scalar when SIMD validation fails');
  fallback.destroy();
  const invalidFallback = createXChaCha20Xor(key, { modules: { chacha: chacha.chacha, chachaSimd: invalid } });
  assert.equal(invalidFallback.simd, false, 'invalid optional XChaCha SIMD falls back to scalar');
  invalidFallback.destroy();
} finally {
  WebAssembly.validate = validate;
}
if (chacha.chachaSimd) {
  var xFallbackReads = 0;
  const modules = { chachaSimd: chacha.chachaSimd };
  Object.defineProperty(modules, 'chacha', { get() { xFallbackReads++; return chacha.chacha; } });
  const single = createXChaCha20Xor(key, { modules });
  assert(single.simd);
  assert.equal(xFallbackReads, 0, 'supported raw XChaCha SIMD does not initialize scalar Wasm');
  single.destroy();
}
assert.throws(() => createAESCipher('bad', key, { modules: {} }), /unknown/);
console.log('Directional Wasm sessions:', checked, 'split AES cases and', singleChecks,
  'single-kernel AES cases;', counterChecks, 'single-kernel CTR edge checks; synchronous scalar fallback selection, caller-owned memory erasure and raw ChaCha/XChaCha checks passed');
