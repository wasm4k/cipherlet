import { fixture, selectedAesSimd, verifyRun } from './cases.mjs';
import { measureRuns } from './measure.mjs';

// Public-operation timings, preserving each library's documented allocation policy.
export function runExtra(libraries, modules, vectors, options) {
  const results = [], names = [...new Set(options.comparisons.flatMap(c => [c.baseline, c.candidate]))];
  for (const mode of options.modes) for (const size of options.sizes) for (const direction of options.directions) {
    const f = fixture(mode === 'xts' ? options.keyBits * 2 : options.keyBits, size), iv = mode === 'ccm' ? f.iv12 : f.iv16;
    const ciphertext = vectors[mode + '-' + size], source = direction === 'encrypt' ? f.input : ciphertext;
    const expected = direction === 'encrypt' ? ciphertext : f.input, contexts = [];
    const backendTargets = { cipherletSimd: false };
    const runs = names.map(name => {
      const output = new Uint8Array(Math.max(source.length, expected.length)); let fn;
      if (name === 'js' || name === 'wasm' || name === 'scalar') {
        const selected = name === 'scalar' ? { ...modules, ctrSimd: undefined, forwardSimd: undefined, inverseSimd: undefined } : modules;
        const context = libraries.lib[mode === 'xts' ? 'createAESXTS' : 'createAES'](f.key,
          { backend: name === 'js' ? 'js' : 'wasm', modules: selected, capacity: options.capacity, gcm: false }); contexts.push(context);
        if (name === 'wasm') backendTargets.cipherletSimd = selectedAesSimd(context, modules, mode, direction);
        fn = mode === 'xts' ? () => context[direction](iv, source, output)
          : mode === 'ccm' ? () => context[direction === 'encrypt' ? 'ccmEncrypt' : 'ccmDecrypt'](iv, source, output, f.aad)
          : () => context[mode + (direction === 'encrypt' ? 'Wrap' : 'Unwrap')](source, output);
      } else if (name === 'native') {
        fn = () => libraries.native({ mode, direction, key: f.key, iv, aad: f.aad, source });
      } else {
        if (mode !== 'kw' && mode !== 'kwp') throw new Error('Reference has no ' + mode + ' adapter');
        fn = () => libraries[name][mode === 'kw' ? 'aeskw' : 'aeskwp'](f.key)[direction](source);
      }
      return { name, output, fn };
    });
    for (const r of runs) verifyRun(r, expected);
    const measured = measureRuns(runs, options);
    for (const r of runs) verifyRun(r, expected);
    results.push({ mode, size, direction, keyBits: options.keyBits, backendTargets, ...measured });
    console.log(mode, size, direction, Object.entries(measured.comparisons).map(([name,c]) =>
      `${name} ${c.median.toFixed(2)}x (lower ${c.lower95.toFixed(2)}, ${c.stable ? 'stable' : 'NOISY'})`).join('; '));
    for (const c of contexts) c.destroy();
  }
  return results;
}
