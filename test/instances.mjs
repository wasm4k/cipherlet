// Exercise caller-owned Wasm instances against independent cipher oracles.
import assert from 'node:assert/strict';
import { createCipheriv, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import lib from './library.js';
import { xchachaKey } from './chacha-vectors.mjs';
import { salsaOracle, secretboxOracle } from './salsa-vectors.mjs';

const dir = process.env.CRYPTO4K_BUILD_DIR;
const memory = pages => new WebAssembly.Memory({ initial: pages, maximum: pages });
const compiled = new Map();
function kernels(mem, names) {
  const result = {};
  for (const name of names) {
    const file = name.replace('Simd', '-simd');
    if (!compiled.has(name)) {
      const bytes = readFileSync(join(dir, file + '.wasm'));
      compiled.set(name, WebAssembly.validate(bytes) ? new WebAssembly.Module(bytes) : null);
    }
    if (compiled.get(name)) result[name] = new WebAssembly.Instance(compiled.get(name), { e: { m: mem } });
  }
  return result;
}
const simdBuild = 'ctr-simd' in JSON.parse(readFileSync(join(dir, 'sizes.json')));
const chachaSimdBuild = 'chacha-simd' in JSON.parse(readFileSync(join(dir, 'sizes.json')));
const salsaSimdBuild = 'salsa-simd' in JSON.parse(readFileSync(join(dir, 'sizes.json')));
const input = Uint8Array.from({ length: 4113 }, (_, i) => 31 * i);
const aad = new Uint8Array([1, 3, 5]);
const plainKey = new Uint8Array(32).fill(7);
function native(name, key, iv, authenticated) {
  const cipher = createCipheriv(name, key, iv, authenticated ? { authTagLength: 16 } : undefined);
  if (authenticated) cipher.setAAD(aad);
  return Buffer.concat([cipher.update(input), cipher.final(), ...(authenticated ? [cipher.getAuthTag()] : [])]);
}

for (const accelerated of simdBuild ? [false, true] : [false]) {
  for (const [family, primary, required, optional, pages] of [
    ['aes', 'aes', ['aes', 'inverse', 'ctr', 'ghash'], ['ctrSimd', 'inverseSimd'], 2],
    ['xts', 'aes', ['aes', 'inverse'], ['inverseSimd', 'forwardSimd'], 1],
    ['chacha', 'chacha', ['chacha'], accelerated && chachaSimdBuild ? ['chachaSimd'] : [], 1],
    ['salsa', 'salsa', ['salsa'], accelerated && salsaSimdBuild ? ['salsaSimd'] : [], 1]
  ]) {
    const mem = memory(pages), bytes = new Uint8Array(mem.buffer);
    const instances = kernels(mem, required.concat(accelerated ? optional : []));
    assert.equal(instances[primary].exports.memory, mem);
    let previous;
    for (let pass = 0; pass < 3; pass++) {
      const options = { backend: 'wasm', instances: pass === 1 ? { ...instances, memory: mem } : instances };
      const key = new Uint8Array(family === 'aes' ? 16 + 8 * pass : family === 'xts' && pass % 2 ? 64 : 32);
      key.fill(pass + 1); key[0]++;
      const extended = pass === 1;
      const name = family === 'aes' ? 'createAES' : family === 'xts' ? 'createAESXTS' :
        family === 'chacha' ? (extended ? 'createXChaCha20' : 'createChaCha20') : (extended ? 'createXSalsa20' : 'createSalsa20');
      bytes.fill(0xa9);
      const ctx = lib[name](key, options);
      // A late cleanup from the previous owner must leave this key intact.
      if (previous) {
        const initialized = bytes.slice();
        previous.destroy();
        assert(bytes.every((byte, i) => byte === initialized[i]), name + ' protects a reused workspace');
      }
      assert.equal(ctx.simd, family === 'salsa' ? accelerated && salsaSimdBuild : optional.some(n => n in instances));
      const iv = new Uint8Array(extended && (family === 'chacha' || family === 'salsa') ? 24 :
        family === 'xts' ? 16 : family === 'salsa' ? 8 : 12).fill(pass + 3);
      let expected, sealed, opened;
      if (family === 'aes') {
        expected = native('aes-' + key.length * 8 + '-gcm', key, iv, true);
        const reference = await webcrypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
        assert.deepEqual(Buffer.from(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, reference, input)), expected);
        sealed = out => ctx.gcmEncrypt(iv, input, out, aad);
        opened = (src, out) => ctx.gcmDecrypt(iv, src, out, aad);
      } else if (family === 'xts') {
        expected = native('aes-' + key.length * 4 + '-xts', key, iv, false);
        sealed = out => ctx.encrypt(iv, input, out);
        opened = (src, out) => ctx.decrypt(iv, src, out);
      } else if (family === 'chacha') {
        const shortIV = extended ? new Uint8Array(12) : iv;
        if (extended) shortIV.set(iv.subarray(16), 4);
        expected = native('chacha20-poly1305', extended ? xchachaKey(key, iv) : key, shortIV, true);
        sealed = out => ctx.encrypt(iv, input, out, aad);
        opened = (src, out) => ctx.decrypt(iv, src, out, aad);
      } else {
        expected = extended ? secretboxOracle(key, iv, input) : salsaOracle(key, iv, input);
        sealed = out => extended ? ctx.encrypt(iv, input, out) : ctx.xor(iv, input, out);
        opened = (src, out) => extended ? ctx.decrypt(iv, src, out) : ctx.xor(iv, src, out);
      }
      const packet = new Uint8Array(expected.length), plain = new Uint8Array(input.length);
      assert.equal(sealed(packet), packet.length);
      assert.deepEqual(packet, new Uint8Array(expected));
      assert.equal(opened(packet, plain), plain.length);
      assert.deepEqual(plain, input);
      if (expected.length > input.length) {
        packet[1] ^= 1; plain.fill(73);
        assert.equal(opened(packet, plain), -1); assert(plain.every(v => v === 73));
      }
      ctx.destroy(); assert(bytes.every(v => v === 0));
      assert.throws(() => sealed(packet), /destroyed/);
      previous = ctx;
    }
  }
}

if (salsaSimdBuild) {
  const mem = memory(1), bytes = new Uint8Array(mem.buffer), instances = kernels(mem, ['salsa', 'salsaSimd']);
  const context = lib.createXSalsa20(plainKey, { backend: 'wasm', instances });
  assert.equal(context.simd, true);
  assert.deepEqual(Object.keys(instances), ['salsa', 'salsaSimd']);
  const nonce = new Uint8Array(24).fill(5), packet = new Uint8Array(input.length + 16), plain = new Uint8Array(input.length);
  assert.equal(context.encrypt(nonce, input, packet), packet.length);
  assert.deepEqual(packet, secretboxOracle(plainKey, nonce, input));
  assert.equal(context.decrypt(nonce, packet, plain), plain.length);
  assert.deepEqual(plain, input);
  context.destroy();
  assert(bytes.every(value => value === 0));
}

// Setup failures after memory is touched still erase the workspace.
const m = memory(1), bytes = new Uint8Array(m.buffer), instances = kernels(m, ['chacha']);
const open = options => lib.createChaCha20(plainKey, { backend: 'wasm', instances, ...options });
bytes.fill(99);
const set = Uint8Array.prototype.set;
Uint8Array.prototype.set = function (value, at) {
  const result = set.call(this, value, at);
  if (this.buffer === m.buffer && value === plainKey) throw new Error('injected setup failure');
  return result;
};
try { assert.throws(() => open(), /injected setup failure/); }
finally { Uint8Array.prototype.set = set; }
assert(bytes.every(v => v === 0));

console.log('Caller-owned Wasm instances: six factories, native correctness and full erasure passed.');
