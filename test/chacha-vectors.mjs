// Independent native oracles; generated data is shared with the browser tests.
import { createCipheriv } from 'node:crypto';

export function chachaVectors() {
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
    255, 256, 257, 1023, 1024, 4095, 4096, 4097, 16384, 65263, 65264, 65265, 65535, 65536]) {
    const key = bytes(32), nonce = bytes(12), input = bytes(size);
    const aad = bytes([0, 1, 15, 16, 17, 257, size + 19][size % 7]);
    const counter = size % 2 ? 4294967296 - Math.max(1, Math.ceil(size / 64)) : size < 65 ? 0xffffffff : size % 3;
    const iv = Buffer.alloc(16); iv.writeUInt32LE(counter); iv.set(nonce, 4);
    const stream = createCipheriv('chacha20', key, iv);
    const xor = Buffer.concat([stream.update(input), stream.final()]);
    const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
    cipher.setAAD(aad);
    const sealed = Buffer.concat([cipher.update(input), cipher.final(), cipher.getAuthTag()]);
    vectors.push(Object.fromEntries(Object.entries({ key, nonce, input, aad, xor, sealed })
      .map(([k, b]) => [k, [...b]])));
    vectors[vectors.length - 1].counter = counter;
  }
  // RFC 8439 sections 2.4.2 and 2.8.2. Hex fixtures are not produced by our cores.
  const hex = s => [...Buffer.from(s.replace(/\s/g, ''), 'hex')];
  const input = [...Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")];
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
export function checkChaCha(library, modules, vectors) {
  let checks = 0;
  function ok(condition, message) { if (!condition) throw new Error(message); checks++; }
  function equal(a, b, message) { ok(a.length === b.length && a.every((v, i) => v === b[i]), message); }
  for (const variant of ['js', 'scalar', ...(modules.chachaSimd ? ['simd'] : [])]) for (const v of vectors) {
    const backend = variant === 'js' ? 'js' : 'wasm';
    const key = new Uint8Array(v.key), nonce = new Uint8Array(v.nonce), aad = new Uint8Array(v.aad);
    const backing = new Uint8Array(v.input.length + 3), input = backing.subarray(1, v.input.length + 1);
    input.set(v.input);
    const ctx = library.createChaCha20(key, { backend, modules: variant === 'scalar' ? { chacha: modules.chacha } : modules,
      capacity: Math.max(16, input.length) });
    ok(ctx.simd === (variant === 'simd'), 'SIMD selection');
    key.fill(0); // Key ownership belongs to the context after setup.
    const out = new Uint8Array(input.length + 33).fill(0xa5), plain = new Uint8Array(input.length + 1).fill(0xa5);
    if (v.xor) {
      ok(ctx.xor(nonce, input, out, v.counter) === input.length, 'stream length');
      equal(out.subarray(0, input.length), v.xor, 'native/RFC stream');
      ok(out[input.length] === 0xa5, 'stream suffix');
      ctx.xor(nonce, out.subarray(0, input.length), plain, v.counter);
      equal(plain.subarray(0, input.length), input, 'stream inversion');
      for (const [start, dest] of [[0, 3], [3, 0], [0, 0]]) {
        const alias = new Uint8Array(input.length + 3); alias.set(input, start);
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
      for (const offset of [0, v.sealed.length - 1]) {
        const bad = new Uint8Array(v.sealed); bad[offset] ^= 1; plain.fill(0xa5);
        ok(ctx.decrypt(nonce, bad, plain, aad) === -1 && plain.every(x => x === 0xa5), 'tamper output untouched');
      }
      nonce[0] ^= 1; plain.fill(0xa5);
      ok(ctx.decrypt(nonce, new Uint8Array(v.sealed), plain, aad) === -1 && plain.every(x => x === 0xa5), 'wrong nonce');
      nonce[0] ^= 1;
      if (aad.length) {
        aad[0] ^= 1;
        ok(ctx.decrypt(nonce, new Uint8Array(v.sealed), plain, aad) === -1 && plain.every(x => x === 0xa5), 'wrong AAD');
        aad[0] ^= 1;
      }
      for (const [start, dest] of [[0, 3], [3, 0], [0, 0]]) {
        const alias = new Uint8Array(input.length + 20); alias.set(input, start);
        const source = alias.subarray(start, start + input.length), output = alias.subarray(dest);
        ctx.encrypt(nonce, source, output, aad);
        equal(output.subarray(0, v.sealed.length), v.sealed, 'overlapping encryption');
        const cipher = new Uint8Array(v.sealed.length + 3); cipher.set(v.sealed, start);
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
