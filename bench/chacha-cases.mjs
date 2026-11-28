import { fixture, verifyRun } from './cases.mjs';
import { measureRuns } from './measure.mjs';

export function makeChaChaRun(name, contexts, libraries, args) {
  const { mode, direction, key, iv, aad, source, expected, extended } = args;
  const output = new Uint8Array(expected.length);
  let fn;
  if (contexts[name]) {
    const ctx = contexts[name];
    fn = mode === 'xor' ? () => ctx.xor(iv, source, output) : () => ctx[direction](iv, source, output, aad);
  } else if (name === 'noble') {
    const raw = libraries.noble[extended ? 'xchacha20' : 'chacha20'];
    const aead = libraries.noble[extended ? 'xchacha20poly1305' : 'chacha20poly1305'];
    fn = mode === 'xor' ? () => raw(key, iv, source, output)
      : () => aead(key, iv, aad)[direction](source, output);
  } else if (name === 'awasm') {
    const raw = libraries.awasm[extended ? 'xchacha20' : 'chacha20'];
    const aead = libraries.awasm[extended ? 'xchacha20poly1305' : 'chacha20poly1305'];
    fn = mode === 'xor' ? () => raw(key, iv)[direction](source, output)
      : () => aead(key, iv, aad)[direction](source);
  } else if (name === 'native') {
    fn = () => libraries.native(args);
  } else throw new Error('Unknown ChaCha benchmark backend: ' + name);
  return { name, fn, output };
}

export function runChaCha(libraries, specifications, vectors, options) {
  const { samples, duration, comparisons, sizes, modes, directions, capacity, extended } = options;
  const key = fixture(256, 0).key, contexts = {}, results = [];
  const names = [...new Set(comparisons.flatMap(c => [c.baseline, c.candidate]))];
  for (const [name, spec] of Object.entries(specifications))
    if (names.includes(name)) contexts[name] = libraries[name][extended ? 'createXChaCha20' : 'createChaCha20'](key, { backend: spec.backend, modules: spec.modules, capacity });
  for (const size of sizes) for (const mode of modes) for (const direction of directions) {
    const f = fixture(256, size), ciphertext = vectors[size + '-' + mode];
    const source = direction === 'encrypt' ? f.input : ciphertext;
    const expected = direction === 'encrypt' ? ciphertext : f.input;
    const iv = extended ? new Uint8Array(24) : f.iv12;
    if (extended) { iv.set(f.iv16); iv.set(f.iv12.subarray(0, 8), 16); }
    const args = { mode, direction, key: f.key, iv, aad: f.aad, source, expected, extended };
    const runs = names.map(name => makeChaChaRun(name, contexts, libraries, args));
    for (const run of runs) verifyRun(run, expected);
    const measured = measureRuns(runs, { samples, duration, comparisons });
    for (const run of runs) verifyRun(run, expected);
    results.push({ size, mode, direction, ...measured });
    console.log(size, mode, direction, Object.entries(measured.comparisons).map(([name, c]) =>
      `${name} ${c.median.toFixed(2)}x (lower ${c.lower95.toFixed(2)}, ${c.stable ? 'stable' : 'NOISY'})`).join('; '));
  }
  for (const ctx of Object.values(contexts)) ctx.destroy();
  return results;
}
