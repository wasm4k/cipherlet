import assert from 'node:assert/strict';
import { createCipheriv, webcrypto } from 'node:crypto';
import lib from './library.js';
import { loadModules } from '../tools/modules.mjs';

const directory = process.env.CRYPTO4K_BUILD_DIR;
assert(directory, 'Set CRYPTO4K_BUILD_DIR to the audited build directory');
const modules = loadModules(directory), scalarModules = { ...modules };
delete scalarModules.ctrSimd; delete scalarModules.inverseSimd; delete scalarModules.forwardSimd;
const { createAES } = lib;
const hex = s => new Uint8Array(Buffer.from(s, 'hex'));
let seed = 0x19ac04, checks = 0;
function bytes(n, offset = 1) {
  const result = new Uint8Array(n + offset + 3).subarray(offset, offset + n);
  for (let i = 0; i < n; i++) { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; result[i] = seed; }
  return result;
}
function equal(a, b, message) { assert.deepEqual(new Uint8Array(a), new Uint8Array(b), message); checks++; }
function native(mode, key, iv, input, aad, tagLength = 128) {
  const c = createCipheriv('aes-' + key.length * 8 + '-' + mode, key, iv, mode === 'gcm' ? { authTagLength: tagLength / 8 } : undefined);
  if (aad) c.setAAD(aad);
  const out = Buffer.concat([c.update(input), c.final()]);
  return mode === 'gcm' ? Buffer.concat([out, c.getAuthTag()]) : out;
}
function nativeCTR(key, iv, input, bits) {
  // Independent block reference: Node AES-ECB plus a BigInt bit-width counter.
  const mask = (1n << BigInt(bits)) - 1n, counter = BigInt('0x' + Buffer.from(iv).toString('hex'));
  const out = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i += 16) {
    const value = (counter & ~mask) | ((counter + BigInt(i / 16)) & mask);
    const c = createCipheriv('aes-' + key.length * 8 + '-ecb', key, null); c.setAutoPadding(false);
    const block = c.update(Buffer.from(value.toString(16).padStart(32, '0'), 'hex'));
    for (let j = 0; j < Math.min(16, input.length - i); j++) out[i + j] = input[i + j] ^ block[j];
  }
  return out;
}
function longIVGCM(key, iv, input, aad) {
  // Independent polynomial GHASH for IVs beyond OpenSSL's public IV length limit.
  const integer = bytes => BigInt('0x' + Buffer.from(bytes).toString('hex'));
  const encode = value => Buffer.from(value.toString(16).padStart(32, '0'), 'hex');
  const block = value => { const c = createCipheriv('aes-' + key.length * 8 + '-ecb', key, null); c.setAutoPadding(false); return c.update(value); };
  const h = integer(block(new Uint8Array(16)));
  function hash(value, data) {
    for (let pos = 0; pos < data.length; pos += 16) {
      const padded = new Uint8Array(16); padded.set(data.subarray(pos, pos + 16));
      const x = value ^ integer(padded); let v = h; value = 0n;
      for (let bit = 127n; bit >= 0n; bit--) {
        if ((x >> bit) & 1n) value ^= v;
        v = (v >> 1n) ^ ((v & 1n) ? 0xe1000000000000000000000000000000n : 0n);
      }
    }
    return value;
  }
  const j0 = hash(hash(0n, iv), encode(BigInt(iv.length) * 8n));
  const counter = encode((j0 & ~0xffffffffn) | ((j0 + 1n) & 0xffffffffn));
  const ciphertext = nativeCTR(key, counter, input, 32);
  const tag = hash(hash(hash(0n, aad), ciphertext), encode(BigInt(aad.length) * (1n << 67n) + BigInt(input.length) * 8n)) ^ integer(block(encode(j0)));
  return new Uint8Array(Buffer.concat([ciphertext, encode(tag)]));
}
for (const length of [1, 31]) {
  const key = bytes(32), iv = bytes(length), input = bytes(33), aad = bytes(17);
  equal(longIVGCM(key, iv, input, aad), native('gcm', key, iv, input, aad), 'polynomial GCM oracle');
}
for (const value of Object.values(modules)) {
  assert(value.length <= 4096);
  const mod = new WebAssembly.Module(value);
  assert.deepEqual(WebAssembly.Module.imports(mod), [{ module: 'e', name: 'm', kind: 'memory' }]);
}

for (const variant of ['js', 'scalar', ...(modules.ctrSimd ? ['simd'] : [])]) {
  const backend = variant === 'js' ? 'js' : 'wasm', selectedModules = variant === 'simd' ? modules : scalarModules;
  for (const keySize of [16, 24, 32]) {
    const key = bytes(keySize), keyCopy = key.slice(), c = createAES(key, { backend, modules: selectedModules });
    assert.equal(c.backend, backend);
    assert.equal(c.simd, variant === 'simd');
    for (const n of [0, 1, 2, 15, 16, 17, 31, 32, 63, 128, 255, 256, 257, 383, 384, 385, 511, 512, 513, 1025, 1500, 4095, 4096, 4097, 8191, 8193, 16383, 53247, 53248, 53249, 65536]) {
      const input = bytes(n), original = input.slice(), iv = bytes(16), ivCopy = iv.slice(), aad = bytes(n % 33);
      for (const mode of ['ctr', 'cbc', 'gcm']) {
        const nonce = mode === 'gcm' ? iv.subarray(0, 12) : iv;
        const expected = native(mode, key, nonce, input, mode === 'gcm' ? aad : undefined);
        const output = bytes(expected.length + 7), suffix = output.slice(expected.length);
        const written = mode === 'ctr' ? c.ctr(iv, input, output) : mode === 'cbc' ? c.cbcEncrypt(iv, input, output) : c.gcmEncrypt(nonce, input, output, aad);
        assert.equal(written, expected.length); equal(output.subarray(0, written), expected, `${backend}/${keySize}/${mode}/${n}`);
        equal(output.subarray(written), suffix, 'output suffix');
        const plaintext = bytes(mode === 'cbc' ? expected.length : n);
        const opened = mode === 'ctr' ? c.ctr(iv, expected, plaintext) : mode === 'cbc' ? c.cbcDecrypt(iv, expected, plaintext) : c.gcmDecrypt(nonce, expected, plaintext, aad);
        assert.equal(opened, n); equal(plaintext.subarray(0, n), input, 'round trip');
        const algo = mode === 'ctr' ? { name: 'AES-CTR', counter: iv, length: 128 } : mode === 'cbc' ? { name: 'AES-CBC', iv } : { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 };
        const wcKey = await webcrypto.subtle.importKey('raw', key, algo.name, false, ['encrypt', 'decrypt']);
        equal(new Uint8Array(await webcrypto.subtle.encrypt(algo, wcKey, input)), expected, 'SubtleCrypto encrypt');
        equal(new Uint8Array(await webcrypto.subtle.decrypt(algo, wcKey, expected)), input, 'SubtleCrypto decrypt');
      }
      equal(input, original, 'input unchanged'); equal(iv, ivCopy, 'IV unchanged');
    }
    // Cached round terms must refresh across carries without changing the
    // fixed prefix when a narrow counter wraps.
    for (let bits = 1; bits <= 128; bits++) {
      const input = bytes(bits === 1 ? 32 : 49), iv = new Uint8Array(16).fill(255), out = bytes(input.length);
      iv[0] = 0xa9;
      c.ctr(iv, input, out, bits); equal(out, nativeCTR(key, iv, input, bits), `CTR wrap ${bits}`);
      const algo = { name: 'AES-CTR', counter: iv, length: bits };
      const k = await webcrypto.subtle.importKey('raw', key, algo.name, false, ['encrypt']);
      equal(out, new Uint8Array(await webcrypto.subtle.encrypt(algo, k, input)), 'SubtleCrypto CTR widths');
    }
    if (variant === 'simd') {
      // Every prefix alignment and representative byte/block tails cross batches.
      for (let alignment = 0; alignment < 8; alignment++) for (const tail of [0, 1, 15, 16, 63, 127]) {
        const iv = bytes(16), input = bytes(4096 + tail), out = bytes(input.length);
        iv[12] = 0x12; iv[15] = alignment;
        c.ctr(iv, input, out); equal(out, native('ctr', key, iv, input), 'SIMD batch edges');
      }
    }
    // Exercise signed JS words, scalar cache refresh and SIMD-to-scalar dispatch.
    // Exact exhaustion, carry past the low word, and narrow counter fields.
    for (const bits of [8, 31, 32, 33, 64, 128]) for (const low of [0xfffffeff, 0xffffff00, 0xffffff01, 0xfffffff9]) {
      const iv = bytes(16), input = bytes(4096), out = bytes(4096);
      new DataView(iv.buffer, iv.byteOffset, iv.byteLength).setUint32(12, low);
      c.ctr(iv, input, out, bits); equal(out, nativeCTR(key, iv, input, bits), 'bulk counter wrap');
      const algo = { name: 'AES-CTR', counter: iv, length: bits };
      const k = await webcrypto.subtle.importKey('raw', key, 'AES-CTR', false, ['encrypt']);
      equal(out, new Uint8Array(await webcrypto.subtle.encrypt(algo, k, input)), 'SubtleCrypto bulk counter wrap');
    }
    for (const ivSize of [1, 8, 12, 16, 31, 65]) {
      for (const tagLength of [32, 64, 96, 104, 112, 120, 128]) {
        const n = variant === 'simd' ? 4133 : 37;
        const iv = bytes(ivSize), input = bytes(n), aad = bytes(43), out = bytes(n + tagLength / 8), dec = bytes(n);
        c.gcmEncrypt(iv, input, out, aad, tagLength);
        equal(out, native('gcm', key, iv, input, aad, tagLength), 'GCM IV/tag sizes');
        assert.equal(c.gcmDecrypt(iv, out, dec, aad, tagLength), n); equal(dec, input);
        if (ivSize >= 12) {
          const algo = { name: 'AES-GCM', iv, additionalData: aad, tagLength };
          const k = await webcrypto.subtle.importKey('raw', key, algo.name, false, ['encrypt']);
          equal(out, new Uint8Array(await webcrypto.subtle.encrypt(algo, k, input)), 'SubtleCrypto GCM sizes');
        }
        const untouched = dec.slice();
        for (const index of [0, 36, out.length - 1]) {
          out[index] ^= 1; assert.equal(c.gcmDecrypt(iv, out, dec, aad, tagLength), -1); equal(dec, untouched, 'no unauthenticated plaintext'); out[index] ^= 1;
        }
        aad[0] ^= 1; assert.equal(c.gcmDecrypt(iv, out, dec, aad, tagLength), -1); equal(dec, untouched);
        aad[0] ^= 1; iv[0] ^= 1; assert.equal(c.gcmDecrypt(iv, out, dec, aad, tagLength), -1); equal(dec, untouched);
      }
    }
    // Every tail width follows a full private window, leaving stale bytes after
    // the short final input. Neither the IV, AAD nor ciphertext may hash them.
    for (let tail = 0; tail < 16; tail++) {
      const nonce = bytes(48 + tail), aad = bytes(53248 + tail), input = bytes(53248 + tail);
      const out = bytes(input.length + 16), plain = bytes(input.length);
      c.gcmEncrypt(nonce, input, out, aad);
      equal(out, native('gcm', key, nonce, input, aad), 'GCM all window tail widths');
      assert.equal(c.gcmDecrypt(nonce, out, plain, aad), input.length);
      equal(plain, input, 'GCM all window tail widths decrypt');
    }
    // A full plaintext window leaves only CBC padding for the next window;
    // one byte more leaves unread input that forward overlap could overwrite.
    for (const mode of ['ctr', 'cbc', 'gcm']) for (const length of [37, 4137, 53248, 53249, 65536]) {
      for (const shift of [-3, 0, 5]) {
        const storage = bytes(length + 64), input = storage.subarray(8, 8 + length), original = input.slice(), iv = bytes(16);
        const needed = mode === 'cbc' ? (Math.floor(length / 16) + 1) * 16 : mode === 'gcm' ? length + 16 : length;
        const output = storage.subarray(8 + shift, 8 + shift + needed);
        const n = mode === 'ctr' ? c.ctr(iv, input, output) : mode === 'cbc' ? c.cbcEncrypt(iv, input, output) : c.gcmEncrypt(iv, input, output);
        equal(output.subarray(0, n), native(mode, key, iv, original), 'overlapping input/output');
      }
      const iv = bytes(16), original = bytes(length), encrypted = native(mode, key, iv, original);
      for (const shift of [-3, 0, 5]) {
        const storage = bytes(length + 96), input = storage.subarray(8, 8 + encrypted.length);
        input.set(encrypted);
        const output = storage.subarray(8 + shift, 8 + shift + encrypted.length);
        const n = mode === 'ctr' ? c.ctr(iv, input, output) : mode === 'cbc' ? c.cbcDecrypt(iv, input, output) : c.gcmDecrypt(iv, input, output);
        equal(output.subarray(0, n), original, 'overlapping decryption');
      }
    }
    for (let iteration = 0; iteration < 40; iteration++) {
      const n = (variant === 'simd' ? 4096 : 0) + bytes(2).reduce((a, v) => a + v, 0), input = bytes(n), iv = bytes(16), out = bytes(n + 16), aad = bytes(iteration * 7);
      const written = c.gcmEncrypt(iv, input, out, aad);
      equal(out.subarray(0, written), native('gcm', key, iv, input, aad), 'random GCM');
      assert.equal(c.gcmDecrypt(iv, out.subarray(0, written), input, aad), n);
      const bits = 1 + bytes(1)[0] % 128, count = Math.min(n, bits < 32 ? 16 * Math.pow(2, bits) : n);
      const part = input.subarray(0, count), result = out.subarray(0, count);
      c.ctr(iv, part, result, bits); equal(result, nativeCTR(key, iv, part, bits), 'random CTR widths');
    }
    const iv = bytes(16), ciphertext = native('cbc', key, iv, bytes(16)), out = bytes(ciphertext.length), untouched = out.slice();
    ciphertext[15] ^= 16; assert.equal(c.cbcDecrypt(iv, ciphertext, out), -1); equal(out, untouched, 'CBC bad padding');
    equal(key, keyCopy, 'key unchanged');
    assert.throws(() => c.ctr(iv, bytes(33), bytes(33), 1));
    assert.throws(() => c.ctr(iv, bytes(1), bytes(1), 0));
    assert.throws(() => c.ctr(iv, bytes(1), bytes(1), 129));
    assert.throws(() => c.ctr(iv, bytes(1), bytes(0)));
    assert.throws(() => c.ctr(iv, bytes(65537), bytes(65537)));
    assert.throws(() => c.cbcDecrypt(iv, bytes(15), bytes(15)));
    assert.throws(() => c.gcmEncrypt(bytes(0), bytes(0), bytes(16)));
    assert.throws(() => c.gcmEncrypt(bytes(12), bytes(0), bytes(16), undefined, 40));
    c.destroy(); c.destroy(); assert.throws(() => c.ctr(iv, bytes(0), bytes(0)));
  }
  // Published zero-key AES-GCM vector, including independent authentication tag.
  const c = createAES(new Uint8Array(16), { backend, modules: selectedModules, capacity: 17 }), out = new Uint8Array(32);
  c.gcmEncrypt(new Uint8Array(12), new Uint8Array(16), out);
  equal(out, hex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf'));
  const aad = bytes(1001), data = bytes(17), iv = bytes(63), output = bytes(33);
  c.gcmEncrypt(iv, data, output, aad); equal(output, native('gcm', new Uint8Array(16), iv, data, aad), 'chunked AAD/IV');
  const tooLong = native('cbc', new Uint8Array(16), new Uint8Array(16), bytes(31));
  const untouched = bytes(tooLong.length), saved = untouched.slice();
  assert.throws(() => c.cbcDecrypt(new Uint8Array(16), tooLong, untouched)); equal(untouched, saved, 'CBC capacity boundary');
  c.destroy();
  const vector = createAES(hex('2b7e151628aed2a6abf7158809cf4f3c'), { backend, modules: selectedModules });
  const vout = new Uint8Array(16);
  vector.ctr(hex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'), hex('6bc1bee22e409f96e93d7e117393172a'), vout);
  equal(vout, hex('874d6191b620e3261bef6864990db6ce'), 'NIST SP 800-38A CTR'); vector.destroy();
}
// Cross multiple windows with carries, large AAD/IVs and authenticated failures.
for (const variant of ['js', 'scalar', ...(modules.ctrSimd ? ['simd'] : [])]) {
  const backend = variant === 'js' ? 'js' : 'wasm', selected = variant === 'simd' ? modules : scalarModules;
  for (const keySize of [16, 24, 32]) for (const gcm of [false, true]) {
    const key = bytes(keySize), input = bytes(106513), iv = bytes(16), out = bytes(input.length + 32);
    const c = createAES(key, { backend, modules: selected, capacity: input.length, gcm });
    for (const bits of [13, 17, 31, 32, 33, 65, 128]) {
      iv.fill(255); iv[0] = 0xa9;
      c.ctr(iv, input, out, bits);
      const k = await webcrypto.subtle.importKey('raw', key, 'AES-CTR', false, ['encrypt']);
      equal(out.subarray(0, input.length), new Uint8Array(await webcrypto.subtle.encrypt(
        { name: 'AES-CTR', counter: iv, length: bits }, k, input)), 'multiple-window counter carry');
    }
    const cipher = native('cbc', key, iv, input), saved = out.slice();
    cipher[cipher.length - 17] ^= 0x80;
    assert.equal(c.cbcDecrypt(iv, cipher, out), -1); equal(out, saved, 'large CBC invalid padding');
    cipher[cipher.length - 17] ^= 0x80;
    assert.equal(c.cbcDecrypt(iv, cipher, out), input.length); equal(out.subarray(0, input.length), input);
    if (gcm) {
      const aad = bytes(106511), nonce = bytes(53249), sealed = bytes(input.length + 16);
      const expected = longIVGCM(key, nonce, input, aad);
      c.gcmEncrypt(nonce, input, sealed, aad); equal(sealed, expected, 'multiple-window GCM IV/AAD');
      const untouched = out.slice();
      for (const at of [53248, 106496, sealed.length - 1]) {
        sealed[at] ^= 1; assert.equal(c.gcmDecrypt(nonce, sealed, out, aad), -1);
        equal(out, untouched, 'large GCM failure preserves output'); sealed[at] ^= 1;
      }
      assert.equal(c.gcmDecrypt(nonce, sealed, out, aad), input.length); equal(out.subarray(0, input.length), input);
    }
    c.destroy();
  }
}
assert.throws(() => createAES(bytes(15)));
assert.throws(() => createAES(bytes(16), { capacity: 0 }));
assert.throws(() => createAES(bytes(16), { backend: 'wasm' }));
assert.equal(createAES(bytes(16)).backend, 'js');
assert.equal(createAES(bytes(16), { modules }).backend, 'wasm');
if (modules.ctrSimd) {
  const invalid = createAES(bytes(16), { modules: { ...scalarModules, ctrSimd: new Uint8Array([0]) } });
  assert.equal(invalid.simd, false); invalid.destroy();
  assert.throws(() => createAES(bytes(16), { modules: { ...modules, ctrSimd: new Uint8Array(4097) } }));
}
if (modules.inverseSimd) {
  for (const keySize of [16, 24, 32]) {
    const key = bytes(keySize), iv = bytes(16);
    for (const selected of [
      { ...scalarModules, inverseSimd: modules.inverseSimd },
      { ...modules, ctrSimd: new Uint8Array([0]) },
      { ...modules, inverseSimd: new Uint8Array([0]) }
    ]) {
      const c = createAES(key, { backend: 'wasm', modules: selected });
      // Every padding width across the SIMD threshold and a later batch edge.
      for (const base of [4064, 4080, 4096, 4208]) for (let tail = 0; tail < 16; tail++) {
        const input = bytes(base + tail), encrypted = native('cbc', key, iv, input);
        const storage = bytes(encrypted.length + 3), ciphertext = storage.subarray(3);
        ciphertext.set(encrypted);
        const output = storage.subarray(0, encrypted.length);
        assert.equal(c.cbcDecrypt(iv, ciphertext, output), input.length);
        equal(output.subarray(0, input.length), input, 'CBC SIMD boundary and overlapping output');
        encrypted[encrypted.length - 17] ^= 0x80; // Corrupt the known padding byte.
        const saved = output.slice();
        assert.equal(c.cbcDecrypt(iv, encrypted, output), -1);
        equal(output, saved, 'CBC SIMD padding failure keeps output untouched');
      }
      c.destroy();
    }
  }
  const invalid = createAES(bytes(16), { modules: { ...scalarModules, inverseSimd: new Uint8Array([0]) } });
  assert.equal(invalid.simd, false); invalid.destroy();
  assert.throws(() => createAES(bytes(16), { modules: { ...modules, inverseSimd: new Uint8Array(4097) } }));
}
console.log(`AES: ${checks} comparisons passed against Node crypto and SubtleCrypto (JS + Wasm)`);
