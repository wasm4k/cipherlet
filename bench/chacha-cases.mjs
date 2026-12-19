import { fixture, verifyRun } from './cases.mjs';
import { measureRuns } from './measure.mjs';

export function makeChaChaRun(name, contexts, libraries, args) {
  const { mode, direction, key, iv, aad, source, expected, extended, salsa } = args;
  const output = new Uint8Array(expected.length + (name === 'noble' && salsa && mode === 'aead' ? (direction === 'encrypt' ? 16 : 48) : 0));
  let fn, dispose;
  if (contexts[name]) {
    const ctx = contexts[name];
    fn = mode === 'xor' ? () => ctx.xor(iv, source, output) : () => ctx[direction](iv, source, output, aad);
  } else if (name === 'noble') {
    const raw = libraries.noble[salsa ? (extended ? 'xsalsa20' : 'salsa20') : (extended ? 'xchacha20' : 'chacha20')];
    const aead = libraries.noble[salsa ? 'xsalsa20poly1305' : (extended ? 'xchacha20poly1305' : 'chacha20poly1305')];
    fn = mode === 'xor' ? () => raw(key, iv, source, output)
      : () => aead(key, iv, salsa ? undefined : aad)[direction](source, output);
  } else if (name === 'awasm' || name === 'awasmClone') {
    const raw = libraries.awasm[salsa ? (extended ? 'xsalsa20' : 'salsa20') : (extended ? 'xchacha20' : 'chacha20')];
    const aead = libraries.awasm[salsa ? 'xsalsa20poly1305' : (extended ? 'xchacha20poly1305' : 'chacha20poly1305')];
    if (name === 'awasmClone') {
      const factory = mode === 'xor' ? raw(key, iv) : aead(key, iv, salsa ? undefined : aad);
      const prepared = factory[direction].create();
      const opening = mode === 'aead' && direction === 'decrypt';
      const data = opening ? source.subarray(salsa ? 16 : 0, salsa ? undefined : -16) : source;
      const tag = opening ? (salsa ? source.subarray(0, 16) : source.subarray(-16)) : undefined;
      const prefix = mode === 'aead' && salsa && direction === 'encrypt' ? 16 : 0;
      const destination = prefix ? output.subarray(prefix) : output;
      fn = () => {
        const stream = prepared.clone();
        const part = stream.update(data, destination), tail = stream.finish(tag);
        output.set(tail.data, prefix + part.length);
        const length = prefix + part.length + tail.data.length;
        if (tail.tag) output.set(tail.tag, prefix ? 0 : length);
        return length + (tail.tag && !prefix ? tail.tag.length : 0);
      };
      dispose = () => prepared.destroy();
    } else fn = mode === 'xor' ? () => raw(key, iv)[direction](source, output)
      : () => aead(key, iv, salsa ? undefined : aad)[direction](source);
  } else if (name === 'native') {
    fn = () => libraries.native(args);
  } else if (name === 'sodium') {
    const operation = mode === 'xor' ? 0 : direction === 'encrypt' ? 1 : 2;
    fn = () => libraries.sodium(operation, key, iv, source, output, aad);
  } else throw new Error('Unknown ChaCha benchmark backend: ' + name);
  return { name, fn, output, dispose };
}

export function runChaCha(libraries, modules, candidateModules, vectors, options) {
  const { samples, duration, comparisons, sizes, modes, directions, capacity, extended, salsa } = options;
  const key = fixture(256, 0).key, contexts = {}, results = [];
  const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
  const core = salsa ? 'salsa' : 'chacha';
  const scalar = bytes => ({ backend: 'wasm', modules: { [core]: bytes[core] } });
  const accelerated = bytes => ({ backend: 'wasm',
    modules: bytes[core + 'Simd'] ? { [core + 'Simd']: bytes[core + 'Simd'] } : bytes });
  const specifications = { js: { backend: 'js' }, wasm: accelerated(modules), scalar: scalar(modules) };
  if (candidateModules) {
    specifications.candidateWasm = accelerated(candidateModules);
    specifications.candidateScalar = scalar(candidateModules);
  }
  for (const [name, spec] of Object.entries(specifications))
    if (names.includes(name)) contexts[name] = libraries.lib[salsa ? (extended ? 'createXSalsa20' : 'createSalsa20') : (extended ? 'createXChaCha20' : 'createChaCha20')](key, { backend: spec.backend, modules: spec.modules, capacity });
  const selectedSimd = Object.fromEntries(Object.entries(contexts).map(([name, ctx]) => [name, ctx.simd]));
  if (contexts.candidateWasm && selectedSimd.candidateWasm !== selectedSimd.wasm)
    throw new Error('Candidate and current build selected different SIMD backends');
  for (const size of sizes) for (const mode of modes) for (const direction of directions) {
    const f = fixture(256, size), ciphertext = vectors[size + '-' + mode];
    const source = direction === 'encrypt' ? f.input : ciphertext;
    const expected = direction === 'encrypt' ? ciphertext : f.input;
    const iv = extended ? new Uint8Array(24) : salsa ? f.iv16.subarray(0, 8) : f.iv12;
    if (extended) { iv.set(f.iv16); iv.set(f.iv12.subarray(0, 8), 16); }
    const args = { mode, direction, key: f.key, iv, aad: f.aad, source, expected, extended, salsa };
    const runs = names.map(name => makeChaChaRun(name, contexts, libraries, args));
    for (const run of runs) verifyRun(run, expected);
    const measured = measureRuns(runs, { samples, duration, warmup: options.warmup, comparisons });
    for (const run of runs) { verifyRun(run, expected); run.dispose?.(); }
    results.push({ size, mode, direction, ...measured });
    console.log(size, mode, direction, Object.entries(measured.comparisons).map(([name, c]) =>
      `${name} ${c.median.toFixed(2)}x (lower ${c.lower95.toFixed(2)}, ${c.stable ? 'stable' : 'NOISY'})`).join('; '));
  }
  for (const ctx of Object.values(contexts)) ctx.destroy();
  return { selectedSimd, results };
}
