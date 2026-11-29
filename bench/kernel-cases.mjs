import { measureRuns } from './measure.mjs';

// Private-core diagnostics: no public-call speed claim may use these timings.
export function runKernelCases(oursBytes, reference, options, expected) {
  const { cipher, mode, size, key, nonce, samples, duration } = options;
  const memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
  const bytes = new Uint8Array(memory.buffer), core = new WebAssembly.Instance(
    new WebAssembly.Module(oursBytes), { e: { m: memory } }).exports;
  const ref = reference.core(), p = 320;
  const input = new Uint8Array(size);
  const counter = mode === 'xor' ? new Uint32Array(ref.segments['state.counter'].buffer,
    ref.segments['state.counter'].byteOffset, 2) : null;
  function init() {
    bytes.fill(0); bytes.set(key); bytes.set(nonce, 32); bytes.set(key, 64);
    ref.segments.buffer.fill(0, 0, size);
    if (mode === 'xor') reference.definition.init(ref, 'encrypt', new Uint8Array(key), new Uint8Array(nonce), { counter: 1 });
    else {
      core.k();
      reference.definition.init(0, size / 16, ref, null, new Uint8Array(key));
    }
  }
  const ours = () => mode === 'xor' ? core.r(p, size, 1, 0) : core.u(p, size);
  const theirs = mode === 'xor' ? () => { counter[0] = 1; counter[1] = 0; ref.encryptBlocks(size / 64, 0, 0); }
    : () => ref.macBlocksAt(0, 0, size / 16, 0, 0);
  function verify() {
    init(); bytes.set(input, p); ours(); theirs();
    if (mode !== 'xor') { core.f(); ref.macFinish(0); }
    const a = bytes.subarray(mode === 'xor' ? p : 176, mode === 'xor' ? p + size : 192);
    const b = mode === 'xor' ? ref.segments.buffer.subarray(0, size) : ref.segments['state.poly.tag_chunks'][0];
    if (a.length !== expected.length || b.length !== expected.length ||
      !a.every((x, i) => x === expected[i] && b[i] === x)) throw new Error('Kernel oracle mismatch: ' + cipher + '/' + mode);
  }
  verify(); init();
  const result = measureRuns([{ name: 'ours', fn: ours }, { name: 'reference', fn: theirs }],
    { samples, duration, comparisons: [{ name: 'scalarKernelVsScalarAwasm', baseline: 'reference', candidate: 'ours' }] });
  verify();
  return { cipher, mode, size, ...result };
}
