// Context lifecycle costs, separate from benchmarks that retain expanded keys.
// Keep only a bounded batch alive; destruction is timed separately from setup.
export function measureSetup(lib, modules, vectors, options) {
  const { samples, duration, batchSize, backends } = options;
  if (!Number.isInteger(samples) || samples < 9 || !Number.isFinite(duration) || duration <= 0 ||
      !Number.isInteger(batchSize) || batchSize < 1 || batchSize > 64) {
    throw new Error('Use at least nine samples, a positive duration and a batch of 1–64');
  }
  const factories = {
    aes: 'createAES',
    xts: 'createAESXTS',
    chacha: 'createChaCha20',
    xchacha: 'createXChaCha20',
    salsa: 'createSalsa20',
    xsalsa: 'createXSalsa20'
  };
  const rows = [];
  for (const vector of vectors) for (const backend of backends) {
    const { algorithm, gcm } = vector;
    const key = new Uint8Array(vector.key);
    const nonce = new Uint8Array(vector.nonce);
    const input = new Uint8Array(vector.input);
    const expected = new Uint8Array(vector.expected);
    let selected = Object.fromEntries(Object.entries(modules).filter(([name]) =>
      backend !== 'scalar' || !name.endsWith('Simd')));
    if (options.preparedModules && backend !== 'js') selected = lib.prepareModules(selected);
    const settings = {
      backend: backend === 'js' ? 'js' : 'wasm',
      modules: selected,
      capacity: Math.max(16, input.length),
      gcm
    };
    const factory = factories[algorithm];
    if (!factory || !['js', 'scalar', 'wasm'].includes(backend)) throw new Error('Unknown setup case');
    const contexts = new Array(batchSize);
    const outputs = Array.from({ length: batchSize }, () => new Uint8Array(expected.length));
    function operation(context, output) {
      if (algorithm === 'aes') {
        if (gcm) return context.gcmEncrypt(nonce, input, output);
        return context.ctr(nonce, input, output);
      }
      if (algorithm === 'salsa') return context.xor(nonce, input, output);
      return context.encrypt(nonce, input, output);
    }
    function verify(output, length) {
      if (length !== expected.length || !expected.every((value, i) => output[i] === value)) {
        throw new Error('Setup benchmark ciphertext mismatch');
      }
    }
    function batch() {
      let count = 0;
      try {
        const start = performance.now();
        for (; count < batchSize; count++) contexts[count] = lib[factory](key, settings);
        const prepared = performance.now();
        for (let i = 0; i < batchSize; i++) operation(contexts[i], outputs[i]);
        const operated = performance.now();
        for (let i = 0; i < batchSize; i++) contexts[i].destroy();
        const destroyed = performance.now();
        count = 0;
        return [
          (prepared - start) * 1e6,
          (operated - prepared) * 1e6,
          (destroyed - operated) * 1e6
        ];
      } finally {
        for (let i = 0; i < count; i++) contexts[i].destroy();
        contexts.fill(null);
      }
    }
    const context = lib[factory](key, settings);
    let simd;
    try {
      simd = context.simd;
      verify(outputs[0], operation(context, outputs[0]));
    } finally {
      context.destroy();
    }
    const warmUntil = performance.now() + Math.max(250, duration * 3);
    do {
      batch();
    } while (performance.now() < warmUntil);
    const times = { setup: [], firstOperation: [], destroy: [] };
    for (let sample = 0; sample < samples; sample++) {
      const totals = [0, 0, 0];
      const start = performance.now();
      let count = 0;
      do {
        const elapsed = batch();
        for (let i = 0; i < 3; i++) totals[i] += elapsed[i];
        count += batchSize;
      } while (performance.now() - start < duration);
      for (const [i, name] of Object.keys(times).entries()) times[name].push(totals[i] / count);
    }
    for (const output of outputs) verify(output, output.length);
    const statistics = Object.fromEntries(Object.entries(times).map(([name, values]) => {
      const sorted = values.slice().sort((a, b) => a - b);
      const quantile = fraction => sorted[Math.floor((sorted.length - 1) * fraction)];
      const median = quantile(0.5);
      const relativeIqr = (quantile(0.75) - quantile(0.25)) / median;
      return [name, { medianNs: median, relativeIqr, stable: relativeIqr <= 0.15, samplesNs: values }];
    }));
    rows.push({ algorithm, gcm, backend, simd, size: input.length, statistics });
    const summary = Object.entries(statistics).map(([name, result]) =>
      `${name} ${(result.medianNs / 1000).toFixed(2)} us ${result.stable ? 'stable' : 'noisy'}`);
    console.log(`${algorithm}${gcm ? '/gcm' : ''} ${backend}: ${summary.join('; ')}`);
  }
  return rows;
}
