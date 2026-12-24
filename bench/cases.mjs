// Shared fixtures and public-API adapters for Node and browser benchmarks.
// Fixed nonces are for deterministic benchmarking only.
export function fixture(keyBits, size, pattern = 'random') {
  if (!['random', 'repeat'].includes(pattern)) throw new Error('Unknown BENCH_PATTERN');
  function bytes(length, seed, repeated) {
    const out = new Uint8Array(length);
    let x = seed >>> 0;
    for (let i = 0; i < length; i++) {
      x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
      out[i] = pattern === 'repeat' ? repeated : x & 255;
    }
    return out;
  }
  return {
    key: bytes(keyBits / 8, 0x7351, 37), iv16: bytes(16, 0x8372, 81),
    iv12: bytes(12, 0x8372, 81), aad: bytes(32, 0x9363, 7),
    input: bytes(size, 0x9e3779b9, 99)
  };
}

export function supports(name, mode) {
  return name !== 'stablelib' || mode === 'ctr' || mode === 'gcm';
}

// An AES context reports SIMD if any optional accelerator is available.
// A variant comparison needs the accelerator for this specific direction.
export function aesSimdModule(mode, direction) {
  if (mode === 'ctr' || mode === 'gcm' || mode === 'ccm') return 'ctrSimd';
  if (mode === 'cbc' && direction === 'decrypt') return 'inverseSimd';
  if (mode === 'xts') return direction === 'decrypt' ? 'inverseSimd' : 'forwardSimd';
  return null;
}

export function selectedAesSimd(context, modules, mode, direction) {
  const name = aesSimdModule(mode, direction);
  if (!context?.simd || !name || !modules[name]) return false;
  return typeof WebAssembly.validate === 'function' && WebAssembly.validate(modules[name]);
}

export function passesAesVariantGate(results) {
  const bulk = results.filter(row => row.size >= 4096 && aesSimdModule(row.mode, row.direction));
  if (!bulk.length) return false;
  return bulk.every(row => {
    const comparison = row.comparisons.wasmVsScalar;
    return row.backendTargets.cipherletSimd && comparison?.stable && comparison.lower95 >= 1.2;
  });
}

export function createMergedScalar(lib, modules, mode, direction, key, capacity) {
  let kernel;
  if (mode === 'ctr') kernel = modules.aesCtr;
  else if (mode === 'gcm') kernel = modules.aesGcm;
  else if (mode === 'cbc') kernel = direction === 'encrypt' ? modules.aes : modules.aesInverse;
  else throw new Error('No standalone scalar kernel for ' + mode);
  const options = { modules: { kernel }, capacity };
  return direction === 'encrypt' ? lib.createAESCipher(mode, key, options) : lib.createAESDecipher(mode, key, options);
}

export function makeRun(name, contexts, libraries, args) {
  const { mode, direction, key, iv, aad, source, expected } = args;
  const output = new Uint8Array(mode === 'cbc' && direction === 'decrypt' ? source.length : expected.length);
  let fn, dispose;
  if (contexts[name]) {
    const ctx = contexts[name];
    if (name === 'mergedScalar') {
      fn = mode === 'gcm' ? () => ctx[direction](iv, source, output, aad) :
        () => ctx[direction](iv, source, output);
    } else if (mode === 'ctr') {
      fn = () => ctx.ctr(iv, source, output);
    } else if (mode === 'cbc') {
      fn = () => ctx[direction === 'encrypt' ? 'cbcEncrypt' : 'cbcDecrypt'](iv, source, output);
    } else {
      fn = () => ctx[direction === 'encrypt' ? 'gcmEncrypt' : 'gcmDecrypt'](iv, source, output, aad);
    }
  } else if (name === 'native') {
    fn = () => libraries.native(args);
  } else if (name === 'noble' || name === 'awasm' || name === 'awasmJs') {
    const lib = libraries[name];
    // Both one-shot GCM APIs reject caller outputs. CTR/CBC support them.
    fn = mode === 'gcm' ? () => lib.gcm(key, iv, aad)[direction](source)
      : () => lib[mode](key, iv)[direction](source, output);
  } else if (name === 'awasmStream' || name === 'awasmClone') {
    const factory = mode === 'gcm' ? libraries.awasm.gcm(key, iv, aad) : libraries.awasm[mode](key, iv);
    const prepared = name === 'awasmClone' ? factory[direction].create() : null;
    const data = mode === 'gcm' && direction === 'decrypt' ? source.subarray(0, -16) : source;
    const tag = mode === 'gcm' && direction === 'decrypt' ? source.subarray(-16) : undefined;
    fn = () => {
      const stream = prepared ? prepared.clone() : factory[direction].create();
      const part = stream.update(data, output);
      const tail = stream.finish(tag);
      output.set(tail.data, part.length);
      let length = part.length + tail.data.length;
      if (tail.tag) { output.set(tail.tag, length); length += tail.tag.length; }
      return length;
    };
    if (prepared) dispose = () => prepared.destroy();
  } else if (name === 'asmcrypto') {
    const lib = libraries.asmcrypto;
    fn = mode === 'gcm' ? () => lib.AES_GCM[direction](source, key, iv, aad, 16)
      : mode === 'cbc' ? () => lib.AES_CBC[direction](source, key, true, iv)
      : () => lib.AES_CTR[direction](source, key, iv);
  } else if (name === 'stablelib') {
    const lib = libraries.stablelib, aes = new lib.AES(key);
    // Retain the expanded key and use the documented IV-reset/output APIs.
    const cipher = mode === 'ctr' ? new lib.CTR(aes, iv) : new lib.GCM(aes);
    fn = mode === 'ctr' ? () => { cipher.setCipher(aes, iv); cipher.streamXOR(source, output); return output; }
      : direction === 'encrypt' ? () => {
        // StableLib 2.0.1 accumulates GHASH into the destination tag bytes.
        output.fill(0, source.length);
        return cipher.seal(iv, source, aad, output);
      } : () => cipher.open(iv, source, aad, output);
    dispose = () => { cipher.clean(); aes.clean(); };
  } else throw new Error('Unknown benchmark backend: ' + name);
  return { name, fn, output, dispose };
}

export function verifyRun(run, expected) {
  const result = run.fn();
  const actual = typeof result === 'number' ? run.output.subarray(0, result) : result;
  verifyBytes(run.name, actual, expected);
}

export function verifyBytes(name, actual, expected) {
  if (!actual || actual.length !== expected.length || !actual.every((v, i) => v === expected[i]))
    throw new Error('Benchmark output mismatch: ' + name);
}
