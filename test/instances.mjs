// Exercise exact native instances across keys; compare cryptographic output
// with independent oracles and check the ownership boundary separately.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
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
    ['chacha', 'chacha', ['chacha'], ['chachaSimd'], 1],
    ['salsa', 'salsa', ['salsa'], ['salsaSimd'], 1]
  ]) {
    const mem = memory(pages), bytes = new Uint8Array(mem.buffer);
    const instances = kernels(mem, required.concat(accelerated ? optional : []));
    assert.equal(instances[primary].exports.memory, mem);
    let previous;
    const sharedCases = [];
    for (let pass = 0; pass < 3; pass++) {
      // The caller can supply the memory explicitly or let the factory infer it.
      const options = { backend: 'wasm', instances: pass === 1 ? { ...instances, memory: mem } : instances };
      const key = new Uint8Array(family === 'aes' ? 16 + 8 * pass : family === 'xts' && pass % 2 ? 64 : 32);
      key.fill(pass + 1); key[0]++;
      const extended = pass === 1;
      const name = family === 'aes' ? 'createAES' : family === 'xts' ? 'createAESXTS' :
        family === 'chacha' ? (extended ? 'createXChaCha20' : 'createChaCha20') : (extended ? 'createXSalsa20' : 'createSalsa20');
      bytes.fill(0xa9);
      let ctx = lib[name](key, options);
      assert.equal(ctx.simd, optional.some(n => n in instances));
      previous?.destroy();
      assert.throws(() => lib[name](key, { ...options, instances: { ...instances } }), /in use/);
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
      assert.equal(opened(packet, plain), plain.length); assert.deepEqual(plain, input);
      if (expected.length > input.length) {
        packet[1] ^= 1; plain.fill(73);
        assert.equal(opened(packet, plain), -1); assert(plain.every(v => v === 73));
      }
      ctx.destroy(); assert(bytes.every(v => v === 0));
      assert.throws(() => sealed(packet), /destroyed/);
      previous = ctx;
      sharedCases.push(() => {
        ctx = lib[name](key, { ...options, instances: { ...instances, mode: 'shared' } });
        return {
          decrypt() {
            plain.fill(0);
            assert.equal(opened(expected, plain), input.length);
            assert.deepEqual(plain, input);
            if (expected.length > input.length) {
              plain.fill(73);
              assert.equal(opened(packet, plain), -1);
              assert(plain.every(v => v === 73));
            }
          },
          encrypt() {
            assert.equal(sealed(packet), expected.length);
            assert.deepEqual(packet, new Uint8Array(expected));
          },
          destroy() { ctx.destroy(); }
        };
      });
    }
    // Restore after decrypt more than once: XTS must also reset its JS schedule cache.
    const live = sharedCases.map(create => create());
    for (const ctx of live) ctx.decrypt();
    for (const ctx of live) ctx.decrypt();
    for (const ctx of live) ctx.encrypt();
    live[1].destroy();
    live[2].destroy(); live[0].encrypt(); live[0].destroy();
    assert(bytes.every(v => v === 0));
  }
}

const m = memory(1), other = memory(1), bytes = new Uint8Array(m.buffer);
const instances = kernels(m, ['chacha']);
const open = opts => lib.createChaCha20(plainKey, { backend: 'wasm', instances, ...opts });
bytes.fill(99);
assert.throws(() => open({ instances: { ...instances, memory: other } }), /same memory/);
assert.throws(() => open({ instances: kernels(memory(1), ['salsa']) }), /instance required/);
assert.throws(() => open({ instances: { chacha: kernels(m, ['ctr']).ctr } }), /exports/);
assert.throws(() => open({ modules: {} }), /modules or instances/);
assert.throws(() => open({ backend: 'js' }), /Wasm backend/);
assert.throws(() => lib.createChaCha20(bytes.subarray(0, 32), { backend: 'wasm', instances }), /aliases/);
assert(bytes.every(v => v === 99));
const aesOne = kernels(m, ['aes', 'inverse', 'ctr']);
assert.throws(() => lib.createAES(plainKey, { backend: 'wasm', instances: aesOne }), /memory size/);
const one = lib.createAES(plainKey, { backend: 'wasm', gcm: false, instances: aesOne });
assert.throws(() => open(), /in use/); one.destroy();
const gcmMem = memory(2), all = kernels(gcmMem, ['aes', 'inverse', 'ctr', 'ghash']);
new Uint8Array(gcmMem.buffer).fill(17);
assert.throws(() => lib.createAES(plainKey, { backend: 'wasm', instances: { ...all, ctr: kernels(m, ['ctr']).ctr } }), /same memory/);
assert(new Uint8Array(gcmMem.buffer).every(v => v === 17));
if (simdBuild) assert.throws(() => open({ instances: { ...instances, chachaSimd: kernels(other, ['chacha']).chacha } }), /same memory/);

// Fail after the key was copied, then verify rollback and availability.
const set = Uint8Array.prototype.set;
Uint8Array.prototype.set = function (value, at) {
  const result = set.call(this, value, at);
  if (this.buffer === m.buffer && value === plainKey) throw new Error('injected setup failure');
  return result;
};
try { assert.throws(() => open(), /injected setup failure/); }
finally { Uint8Array.prototype.set = set; }
assert(bytes.every(v => v === 0));

// Imported-only binaries need the explicit memory because JS cannot inspect imports of an instance.
const wat = execFileSync(process.env.WASM2WAT || 'wasm2wat', [join(dir, 'chacha.wasm')], { encoding: 'utf8' });
const importedOnly = wat.replace('(export "memory" (memory 0))', '');
assert.notEqual(importedOnly, wat);
const binary = execFileSync(process.env.WAT2WASM || 'wat2wasm', ['-', '--output=-'], { input: importedOnly });
const chacha = new WebAssembly.Instance(new WebAssembly.Module(binary), { e: { m } });
assert.throws(() => open({ instances: { chacha } }), /supply the imported/);

// The caller fixes allocation policy. No Wasm constructors are permitted once the slots exist.
const originals = {};
for (const name of ['Module', 'Instance', 'Memory']) {
  originals[name] = WebAssembly[name];
  WebAssembly[name] = new Proxy(originals[name], { construct() { throw new Error('unexpected constructor: ' + name); } });
}
try {
  const iv = new Uint8Array(12), out = new Uint8Array(input.length + 16);
  for (const slot of [instances, { chacha, memory: m }]) {
    const ctx = open({ instances: slot });
    iv[0]++; ctx.encrypt(iv, input, out, aad);
    assert.deepEqual(Buffer.from(out), native('chacha20-poly1305', plainKey, iv, true));
    ctx.destroy();
  }
} finally { Object.assign(WebAssembly, originals); }

// Observe copies at the workspace boundary, including erasure of the parked key.
const share = key => lib.createChaCha20(key, { backend: 'wasm', instances: { chacha, memory: m, mode: 'shared' } });
const keyB = new Uint8Array(32).fill(23), first = share(plainKey), second = share(keyB);
const iv = new Uint8Array(12), out = new Uint8Array(input.length + 16);
const expectedA = native('chacha20-poly1305', plainKey, iv, true);
const expectedB = native('chacha20-poly1305', keyB, iv, true);
assert.throws(() => open(), /in use/);
assert.throws(() => open({ instances: { ...instances, mode: 'other' } }), /mode/);
assert.throws(() => first.encrypt(iv, input, bytes), /aliases/);
let restores = 0, savedKey, failRestore = false;
Uint8Array.prototype.set = function (value, at) {
  const result = set.call(this, value, at);
  if (this.buffer === m.buffer && at === 0 && value.length === 32) {
    restores++;
    savedKey = value;
    assert.throws(() => second.encrypt(iv, input, out), /in use/);
    assert.throws(() => second.destroy(), /in use/);
    assert.throws(() => share(keyB), /in use/);
    if (failRestore) throw new Error('injected restore failure');
  }
  return result;
};
try {
  first.encrypt(iv, input, out, aad); assert.deepEqual(Buffer.from(out), expectedA);
  first.decrypt(iv, out, new Uint8Array(input.length), aad);
  assert.equal(restores, 1, 'consecutive calls do not restore the resident key');
  const firstSnapshot = savedKey;
  failRestore = true;
  assert.throws(() => second.encrypt(iv, input, out, aad), /restore failure/);
  assert(bytes.every(v => v === 0));
  failRestore = false;
  second.encrypt(iv, input, out, aad); assert.deepEqual(Buffer.from(out), expectedB);
  const secondSnapshot = savedKey;
  first.destroy(); first.destroy();
  assert(firstSnapshot.every(v => v === 0));
  assert.deepEqual(secondSnapshot, keyB);
  assert.throws(() => first.xor(iv, input, out), /destroyed/);
  second.encrypt(iv, input, out, aad); assert.deepEqual(Buffer.from(out), expectedB);
  second.destroy(); assert(secondSnapshot.every(v => v === 0));
} finally { Uint8Array.prototype.set = set; }
assert(bytes.every(v => v === 0));
const exclusive = open();
assert.throws(() => share(keyB), /in use/);
exclusive.destroy();

// A failed shared open can erase the workspace but must preserve all other keys.
const survivor = share(plainKey);
Uint8Array.prototype.set = function (value, at) {
  const result = set.call(this, value, at);
  if (this.buffer === m.buffer && value === keyB) throw new Error('injected setup failure');
  return result;
};
try { assert.throws(() => share(keyB), /setup failure/); }
finally { Uint8Array.prototype.set = set; }
assert(bytes.every(v => v === 0));
survivor.encrypt(iv, input, out, aad); assert.deepEqual(Buffer.from(out), expectedA);
survivor.destroy(); assert(bytes.every(v => v === 0));

// A one-page workspace can hold different families. In particular the AES
// public tables must be restored after a stream cipher has used their bytes.
const mixed = { ...aesOne, ...instances, mode: 'shared' };
const aesKey = new Uint8Array(16).fill(41), iv16 = new Uint8Array(16);
const block = lib.createAES(aesKey, { backend: 'wasm', instances: mixed, gcm: false });
const stream = lib.createChaCha20(keyB, { backend: 'wasm', instances: mixed });
const cipher = native('aes-128-ctr', aesKey, iv16), moved = new Uint8Array(input.length + 1);
for (let i = 0; i < 2; i++) {
  moved.set(input);
  block.ctr(iv16, moved.subarray(0, -1), moved.subarray(1));
  assert.deepEqual(Buffer.from(moved.subarray(1)), cipher);
  stream.encrypt(iv, input, out, aad); assert.deepEqual(Buffer.from(out), expectedB);
}
stream.destroy(); block.destroy(); assert(bytes.every(v => v === 0));
console.log('Caller-owned Wasm instances: six factories, exclusive and shared keys, authentication, isolation and full erasure passed.');
