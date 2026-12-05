// Bounded differential fuzzing. Reproduce any failure with FUZZ_SEED and FUZZ_CASE.
import assert from 'node:assert/strict';
import { createCipheriv, webcrypto } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import lib from './library.js';
import { loadModules, loadChaChaModules, loadSalsaModules } from '../tools/modules.mjs';
import { xchachaKey, checkChaCha } from './chacha-vectors.mjs';
import { salsaOracle, secretboxOracle, checkSalsa } from './salsa-vectors.mjs';
import { checkAESModes } from './aes-modes-vectors.mjs';

const directory = process.env.CRYPTO4K_BUILD_DIR;
assert(directory, 'Set CRYPTO4K_BUILD_DIR');
const seed = Number(process.env.FUZZ_SEED || 0x4c7129);
const duration = Number(process.env.FUZZ_MS || 30000);
const target = process.env.FUZZ_CASE === undefined ? undefined : Number(process.env.FUZZ_CASE);
assert(Number.isInteger(seed) && seed >= 0 && seed <= 0xffffffff, 'FUZZ_SEED must be a uint32');
assert(Number.isFinite(duration) && duration > 0 && duration <= 60000, 'FUZZ_MS must be 1..60000');
assert(target === undefined || (Number.isInteger(target) && target >= 0), 'FUZZ_CASE must be nonnegative');
const modules = { ...loadModules(directory), ...loadChaChaModules(directory), ...loadSalsaModules(directory) };
const scalar = Object.fromEntries(Object.entries(modules).filter(([name]) => !name.endsWith('Simd')));
const algorithms = ['ctr', 'cbc', 'gcm', 'ccm', 'kw', 'kwp', 'xts', 'chacha', 'xchacha', 'salsa', 'xsalsa'];
const boundaries = [0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 257, 4095, 4096, 4097,
  53247, 53248, 53249, 65215, 65216, 65217, 65279, 65280, 65281, 65537, 106513, 130561];
let state;
function random() {
  state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
  return state >>> 0;
}
function bytes(length) {
  return Uint8Array.from({ length }, () => random() & 255);
}
function native(mode, key, iv, input, aad, tagLength = 16) {
  const wrapping = mode === 'kw' || mode === 'kwp';
  const algorithm = wrapping ? 'id-aes' + key.length * 8 + '-wrap' + (mode === 'kwp' ? '-pad' : '')
    : 'aes-' + key.length * (mode === 'xts' ? 4 : 8) + '-' + mode;
  const cipher = createCipheriv(algorithm, key, iv,
    mode === 'ccm' || mode === 'gcm' ? { authTagLength: tagLength } : undefined);
  if (mode === 'ccm' || mode === 'gcm') cipher.setAAD(aad, { plaintextLength: input.length });
  const parts = [cipher.update(input), cipher.final()];
  if (mode === 'ccm' || mode === 'gcm') parts.push(cipher.getAuthTag());
  return new Uint8Array(Buffer.concat(parts));
}

const started = performance.now(), coverage = {};
let iterations = 0, checks = 0;
console.log('Fuzz seed:', seed, '; budget:', duration, 'ms');
do {
  const iteration = target === undefined ? iterations : target;
  // Independent per-case seeds allow replay without running preceding cases.
  state = (seed ^ Math.imul(iteration + 1, 0x9e3779b9)) >>> 0 || 1;
  const mode = algorithms[iteration % algorithms.length];
  let size = iteration % 2 ? random() % 8193 : boundaries[random() % boundaries.length];
  if (mode === 'kw') size = Math.max(16, Math.min(53240, size) & ~7);
  if (mode === 'kwp') size = Math.max(1, Math.min(53240, size));
  if (mode === 'xts') size = Math.max(16, size);
  const input = bytes(size), aad = bytes(random() % 2 ? random() % 64 : 53249);
  let keyLength;
  if (mode === 'xts') keyLength = random() % 2 ? 32 : 64;
  else if (mode.includes('chacha') || mode.includes('salsa')) keyLength = 32;
  else keyLength = [16, 24, 32][random() % 3];
  const key = bytes(keyLength);
  try {
    if (mode.includes('chacha')) {
      const extended = mode === 'xchacha', nonce = bytes(extended ? 24 : 12);
      const nativeKey = extended ? xchachaKey(key, nonce) : key;
      const nativeNonce = extended ? new Uint8Array(12) : nonce;
      if (extended) nativeNonce.set(nonce.subarray(16), 4);
      const counter = iteration % 2 ? 0x100000000 - Math.max(1, Math.ceil(size / 64)) : random() % 65536;
      const iv = Buffer.alloc(16); iv.writeUInt32LE(counter); iv.set(nativeNonce, 4);
      const stream = createCipheriv('chacha20', nativeKey, iv);
      const cipher = createCipheriv('chacha20-poly1305', nativeKey, nativeNonce, { authTagLength: 16 });
      cipher.setAAD(aad);
      checks += checkChaCha(lib, modules, [{ key, nonce, input, aad, counter,
        xor: Buffer.concat([stream.update(input), stream.final()]),
        sealed: Buffer.concat([cipher.update(input), cipher.final(), cipher.getAuthTag()]) }], extended);
    } else if (mode.includes('salsa')) {
      const extended = mode === 'xsalsa', nonce = bytes(extended ? 24 : 8);
      checks += checkSalsa(lib, modules, [{ extended, key, nonce, input,
        raw: salsaOracle(key, nonce, input), sealed: extended ? secretboxOracle(key, nonce, input) : null }]);
    } else if (['ccm', 'kw', 'kwp', 'xts'].includes(mode)) {
      const nonce = mode === 'kw' ? new Uint8Array(8).fill(166) : mode === 'kwp' ? Uint8Array.of(166, 89, 89, 166)
        : bytes(mode === 'ccm' ? 7 + random() % (size > 65535 ? 6 : 7) : 16);
      const tagLength = (4 + 2 * (random() % 7)) * 8;
      checks += checkAESModes(lib, modules, [{ mode, key, nonce, input, aad, tagLength,
        cipher: native(mode, key, nonce, input, aad, tagLength / 8) }]);
    } else {
      const iv = bytes(mode === 'gcm' ? [12, 16, 31][random() % 3] : 16);
      const tagLength = [4, 8, 12, 13, 14, 15, 16][random() % 7];
      const expected = native(mode, key, iv, input, aad, tagLength);
      const imported = await webcrypto.subtle.importKey('raw', key, 'AES-' + mode.toUpperCase(), false, ['encrypt']);
      const algorithm = mode === 'ctr' ? { name: 'AES-CTR', counter: iv, length: 128 }
        : { name: 'AES-' + mode.toUpperCase(), iv, additionalData: aad, tagLength: tagLength * 8 };
      assert.deepEqual(new Uint8Array(await webcrypto.subtle.encrypt(algorithm, imported, input)), expected);
      for (const variant of ['js', 'scalar', 'simd']) {
        const context = lib.createAES(key, { backend: variant === 'js' ? 'js' : 'wasm',
          modules: variant === 'simd' ? modules : scalar, capacity: Math.max(16, size) });
        try {
          const shift = [-17, -1, 0, 3, 53249][random() % 5];
          const start = 32 + Math.max(0, -shift), destination = start + shift;
          const storage = new Uint8Array(size + Math.abs(shift) + 96).fill(91);
          const source = storage.subarray(start, start + size), output = storage.subarray(destination, destination + expected.length);
          source.set(input);
          const written = mode === 'ctr' ? context.ctr(iv, source, output)
            : mode === 'cbc' ? context.cbcEncrypt(iv, source, output) : context.gcmEncrypt(iv, source, output, aad, tagLength * 8);
          assert.equal(written, expected.length); assert.deepEqual(output, expected);
          const plain = storage.subarray(start, start + expected.length);
          const opened = mode === 'ctr' ? context.ctr(iv, output, plain)
            : mode === 'cbc' ? context.cbcDecrypt(iv, output, plain) : context.gcmDecrypt(iv, output, plain, aad, tagLength * 8);
          assert.equal(opened, size); assert.deepEqual(plain.subarray(0, size), input);
          if (mode === 'gcm') {
            const tampered = expected.slice(); tampered[random() % tampered.length] ^= 1;
            plain.fill(91);
            assert.equal(context.gcmDecrypt(iv, tampered, plain, aad, tagLength * 8), -1);
            assert(plain.every(value => value === 91));
          }
          checks += 6;
        } finally { context.destroy(); }
      }
    }
  } catch (error) {
    writeFileSync(join(directory, 'fuzz-failure.json'), JSON.stringify({ seed, iteration, mode, size, error: error.message }, null, 2) + '\n');
    throw new Error('Fuzz failure: FUZZ_SEED=' + seed + ' FUZZ_CASE=' + iteration + ' (' + mode + ', ' + size + ' bytes)', { cause: error });
  }
  coverage[mode] = (coverage[mode] || 0) + 1;
  iterations++;
} while (target === undefined && (iterations < algorithms.length || performance.now() - started < duration));
const report = { seed, iterations, checks, elapsedMilliseconds: performance.now() - started, coverage };
writeFileSync(join(directory, 'fuzz-result.json'), JSON.stringify(report, null, 2) + '\n');
console.log('Fuzz passed:', report);
