// Independent native oracles; generated data is shared with the browser tests.
import { createCipheriv } from 'node:crypto';
import assert from 'node:assert/strict';

// Independent array-based HChaCha oracle. Production reuses a stream block
// and removes feed-forward; this computes the permutation directly instead.
export function xchachaKey(key, nonce) {
  const x = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
  const word = (b, p) => (b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)) >>> 0;
  for (let i = 0; i < 32; i += 4) x.push(word(key, i));
  for (let i = 0; i < 16; i += 4) x.push(word(nonce, i));
  const rotate = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
  function quarter(a, b, c, d) {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotate(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotate(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotate(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotate(x[b] ^ x[c], 7);
  }
  for (let i = 0; i < 10; i++) {
    for (let j = 0; j < 4; j++) quarter(j, j + 4, j + 8, j + 12);
    for (let j = 0; j < 4; j++) quarter(j, 4 + (j + 1) % 4, 8 + (j + 2) % 4, 12 + (j + 3) % 4);
  }
  const result = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) result.writeUInt32LE(x[i < 4 ? i : i + 8], 4 * i);
  return result;
}

export function chachaVectors(extended = false) {
  let seed = 0x814397;
  function bytes(n) {
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; b[i] = seed;
    }
    return b;
  }
  const vectors = [];
  for (const size of [...Array.from({ length: 81 }, (_, i) => i), 127, 128, 129,
    255, 256, 257, 1023, 1024, 4095, 4096, 4097, 8191, 16383, 16384, 65263, 65264, 65265, 65279, 65280, 65281, 65535, 65536, 130559, 130560, 130561]) {
    const key = bytes(32), nonce = bytes(extended ? 24 : 12), input = bytes(size);
    const aad = bytes([0, 1, 15, 16, 17, 257, size + 19][size % 7]);
    const counter = size % 2 ? 4294967296 - Math.max(1, Math.ceil(size / 64)) : size < 65 ? 0xffffffff : size % 3;
    const nativeKey = extended ? xchachaKey(key, nonce) : key;
    const nativeNonce = extended ? new Uint8Array(12) : nonce;
    if (extended) nativeNonce.set(nonce.subarray(16), 4);
    const iv = Buffer.alloc(16); iv.writeUInt32LE(counter); iv.set(nativeNonce, 4);
    const stream = createCipheriv('chacha20', nativeKey, iv);
    const xor = Buffer.concat([stream.update(input), stream.final()]);
    const cipher = createCipheriv('chacha20-poly1305', nativeKey, nativeNonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const sealed = Buffer.concat([cipher.update(input), cipher.final(), cipher.getAuthTag()]);
    vectors.push(Object.fromEntries(Object.entries({ key, nonce, input, aad, xor, sealed })
      .map(([k, b]) => [k, [...b]])));
    vectors[vectors.length - 1].counter = counter;
  }
  // RFC 8439 sections 2.4.2 and 2.8.2. Hex fixtures are not produced by our cores.
  const hex = s => [...Buffer.from(s.replace(/\s/g, ''), 'hex')];
  const input = [...Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")];
  if (extended) {
    // draft-irtf-cfrg-xchacha-03 sections 2.2.1 and A.3.1.
    assert.equal(xchachaKey(Uint8Array.from({ length: 32 }, (_, i) => i),
      hex('000000090000004a0000000031415927')).toString('hex'),
      '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc');
    vectors.push({
      key: Array.from({ length: 32 }, (_, i) => i + 128),
      nonce: Array.from({ length: 24 }, (_, i) => i + 64), input,
      aad: hex('50515253c0c1c2c3c4c5c6c7'), counter: 1,
      sealed: hex(`bd6d179d3e83d43b9576579493c0e9395 72a1700252bfaccbed2902c21396cbb7
        31c7f1b0b4aa6440bf3a82f4eda7e39a e64c6708c54c216cb96b72e1213b4522
        f8c9ba40db5d945b11b69b982c1bb9e3 f3fac2bc369488f76b2383565d3fff921
        f9664c97637da9768812f615c68b13b52 ec0875924c1c7987947deafd8780acf49`)
    });
    // libsodium test/default/xchacha20.c, raw stream test vector 1.
    const xor = hex('c6e9758160083ac604ef90e712ce6e75d7797590744e0cf060f013739c');
    vectors.push({ key: hex('79c99798ac67300bbb2704c95c341e3245f3dcb21761b98e52ff45b24f304fc4'),
      nonce: hex('b33ffd3096479bcfbc9aee49417688a0a2554f8d95389419'),
      input: new Array(xor.length).fill(0), aad: [], counter: 0, xor });
    return vectors;
  }
  vectors.push({
    key: Array.from({ length: 32 }, (_, i) => i + 128), nonce: hex('070000004041424344454647'), input,
    aad: hex('50515253c0c1c2c3c4c5c6c7'), counter: 1,
    sealed: hex(`d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6
      3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
      92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
      3ff4def08e4b7a9de576d26586cec64b 6116 1ae10b594f09e26a7e902ecbd0600691`)
  });
  vectors.push({
    key: Array.from({ length: 32 }, (_, i) => i), nonce: hex('000000000000004a00000000'), input,
    aad: [], counter: 1,
    xor: hex(`6e2e359a2568f98041ba0728dd0d6981 e97e7aec1d4360c20a27afccfd9fae0b
      f91b65c5524733ab8f593dabcd62b357 1639d624e65152ab8f530c359f0861d8
      07ca0dbf500d6a6156a38e088a22b65e 52bc514d16ccf806818ce91ab7793736
      5af90bbf74a35be6b40b8eedf2785e42 874d`)
  });
  return vectors;
}

// This function is serialized unchanged into Chromium, so it has no imports.
export function checkChaCha(library, modules, vectors, extended = false, variants) {
  let checks = 0;
  function ok(condition, message) { if (!condition) throw new Error(message); checks++; }
  function equal(a, b, message) { ok(a.length === b.length && a.every((v, i) => v === b[i]), message); }
  // Cover both exact-capacity output views and shorter outputs in reused contexts.
  for (const variant of variants || ['js', 'scalar', ...(modules.chachaSimd ? ['simd'] : [])]) for (const v of vectors)
    for (const capacity of [Math.max(16, v.input.length), ...([255, 256, 257, 8191, 16383].includes(v.input.length) ? [65536] : [])]) {
    const backend = variant === 'js' ? 'js' : 'wasm';
    const selected = variant === 'scalar' ? { chacha: modules.chacha } :
      variant === 'simd' ? { chacha: modules.chacha, chachaSimd: modules.chachaSimd } : undefined;
    const key = new Uint8Array(v.key), nonce = new Uint8Array(v.nonce), aad = new Uint8Array(v.aad);
    const backing = new Uint8Array(v.input.length + 3), input = backing.subarray(1, v.input.length + 1);
    input.set(v.input);
    const ctx = library[extended ? 'createXChaCha20' : 'createChaCha20'](key, { backend, modules: selected, capacity });
    ok(ctx.simd === (variant === 'simd'), 'SIMD selection');
    key.fill(0); // Key ownership belongs to the context after setup.
    const overlaps = [[0, 3], [3, 0], [0, 0]];
    if (input.length > 65280) overlaps.push([0, 65281], [65281, 0]);
    const out = new Uint8Array(input.length + 33).fill(0xa5), plain = new Uint8Array(input.length + 1).fill(0xa5);
    if (v.xor) {
      ok(ctx.xor(nonce, input, out, v.counter) === input.length, 'stream length');
      equal(out.subarray(0, input.length), v.xor, 'native/RFC stream');
      ok(out[input.length] === 0xa5, 'stream suffix');
      ctx.xor(nonce, out.subarray(0, input.length), plain, v.counter);
      equal(plain.subarray(0, input.length), input, 'stream inversion');
      for (const [start, dest] of overlaps) {
        const alias = new Uint8Array(input.length + Math.max(start, dest)); alias.set(input, start);
        const source = alias.subarray(start, start + input.length), output = alias.subarray(dest);
        ctx.xor(nonce, source, output, v.counter);
        equal(output.subarray(0, input.length), v.xor, 'overlapping stream');
      }
    }
    if (v.sealed) {
      ok(ctx.encrypt(nonce, input, out, aad) === input.length + 16, 'AEAD length');
      equal(out.subarray(0, input.length + 16), v.sealed, 'native/RFC AEAD');
      ok(out[input.length + 16] === 0xa5, 'encryption suffix');
      ok(ctx.decrypt(nonce, new Uint8Array(v.sealed), plain, aad) === input.length, 'decryption length');
      equal(plain.subarray(0, input.length), input, 'plaintext');
      ok(plain[input.length] === 0xa5, 'decryption suffix');
      for (const offset of [0, v.sealed.length - 1, ...(input.length > 65280 ? [65280] : [])]) {
        const bad = new Uint8Array(v.sealed); bad[offset] ^= 1; plain.fill(0xa5);
        ok(ctx.decrypt(nonce, bad, plain, aad) === -1 && plain.every(x => x === 0xa5), 'tamper output untouched');
        const saved = bad.slice();
        ok(ctx.decrypt(nonce, bad, bad.subarray(1), aad) === -1, 'tamper with overlapping output');
        equal(bad, saved, 'failed overlap untouched');
      }
      nonce[0] ^= 1; plain.fill(0xa5);
      ok(ctx.decrypt(nonce, new Uint8Array(v.sealed), plain, aad) === -1 && plain.every(x => x === 0xa5), 'wrong nonce');
      nonce[0] ^= 1;
      if (aad.length) {
        aad[0] ^= 1;
        ok(ctx.decrypt(nonce, new Uint8Array(v.sealed), plain, aad) === -1 && plain.every(x => x === 0xa5), 'wrong AAD');
        aad[0] ^= 1;
      }
      for (const [start, dest] of overlaps) {
        const alias = new Uint8Array(input.length + 16 + Math.max(start, dest)); alias.set(input, start);
        const source = alias.subarray(start, start + input.length), output = alias.subarray(dest);
        ctx.encrypt(nonce, source, output, aad);
        equal(output.subarray(0, v.sealed.length), v.sealed, 'overlapping encryption');
        const cipher = new Uint8Array(v.sealed.length + Math.max(start, dest)); cipher.set(v.sealed, start);
        const cipherSource = cipher.subarray(start, start + v.sealed.length), target = cipher.subarray(dest);
        ok(ctx.decrypt(nonce, cipherSource, target, aad) === input.length, 'overlapping decryption length');
        equal(target.subarray(0, input.length), input, 'overlapping decryption');
      }
    }
    equal(input, v.input, 'input unchanged'); equal(nonce, v.nonce, 'nonce unchanged');
    ctx.destroy(); ctx.destroy();
    let threw = false; try { ctx.xor(nonce, input, out); } catch { threw = true; }
    ok(threw, 'destroy disables operations');
  }
  return checks;
}
