import assert from 'node:assert/strict';
import { passesAesVariantGate, selectedAesSimd } from '../bench/cases.mjs';
import { runChaCha } from '../bench/chacha-cases.mjs';
import { bootstrapMedianInterval, measureAsyncBaseline } from '../bench/measure.mjs';

// Both medians occur well above 2.5% of the time when sampling with
// replacement. Resampling without replacement would wrongly pass the 1.20 gate.
for (const length of [16, 32, 64]) {
  const ratios = new Array(length).fill(1.21);
  ratios.fill(1.14, 0, length / 2 - 1);
  assert.deepEqual(bootstrapMedianInterval(ratios), [1.14, 1.21]);
}

// One accelerator can set the context flag while another direction falls back.
const context = { simd: true };
const modules = { inverseSimd: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]) };
assert(selectedAesSimd(context, modules, 'cbc', 'decrypt'));
assert(selectedAesSimd(context, modules, 'xts', 'decrypt'));
assert(!selectedAesSimd(context, modules, 'xts', 'encrypt'));
assert(!selectedAesSimd(context, modules, 'gcm', 'encrypt'));
const bulk = {
  size: 4096, mode: 'cbc', direction: 'decrypt', backendTargets: { cipherletSimd: true },
  comparisons: { wasmVsScalar: { stable: true, lower95: 1.2 } }
};
const fallback = { ...bulk, direction: 'encrypt', backendTargets: { cipherletSimd: false } };
assert(passesAesVariantGate([bulk, fallback]));
assert(!passesAesVariantGate([bulk, { ...fallback, mode: 'ctr' }]));
assert(!passesAesVariantGate([bulk, { ...fallback, mode: 'xts' }]));
assert(!passesAesVariantGate([fallback]));

// Launching the next encryption before the previous Promise resolves would
// measure queue submission. It could also overlap the synchronous sample.
const order = [];
let pending = 0, maxPending = 0;
function mark(side) {
  if (order[order.length - 1] !== side) order.push(side);
}
for (const reverse of [false, true]) {
  order.length = 0;
  const result = await measureAsyncBaseline(async () => {
    mark('native');
    maxPending = Math.max(maxPending, ++pending);
    await new Promise(resolve => setImmediate(resolve));
    pending--;
  }, () => {
    assert.equal(pending, 0);
    mark('js');
  }, { name: 'jsVsNative', baseline: 'native', candidate: 'js' }, {
    samples: 3, duration: 1, warmup: 1, reverse, captureOrder: true
  });
  assert.equal(maxPending, 1);
  const pair = reverse ? ['js', 'native'] : ['native', 'js'];
  assert.deepEqual(order, [...pair, ...pair, ...pair]);
  assert.deepEqual(result.sampleOrder, reverse
    ? ['js', 'native', 'native', 'js', 'js', 'native']
    : ['native', 'js', 'js', 'native', 'native', 'js']);
  assert.equal(result.comparisons.jsVsNative.baselineSamples.length, 3);
  assert(result.ns.native > 0 && result.ns.js > 0);
}

// Exercise the stream adapter too. It used to report the requested order
// while dropping it before timing and asking awasm to allocate every result.
const calls = [];
const streamOrder = [];
function markStream(side) {
  if (streamOrder[streamOrder.length - 1] !== side) streamOrder.push(side);
}
let destination;
const awasm = {
  chacha20poly1305() {
    return {
      encrypt(input, output) {
        calls.push('awasm');
        markStream('awasm');
        if (!destination) destination = output;
        assert.equal(output, destination);
        assert.equal(output.length, input.length + 16);
        return output;
      }
    };
  }
};
const lib = {
  createChaCha20() {
    return {
      encrypt(iv, input, output) { calls.push('wasm'); markStream('wasm'); return output.length; },
      destroy() {}
    };
  }
};
const log = console.log;
console.log = function () {};
try {
  runChaCha({ awasm, lib }, {}, null, { '16-aead': new Uint8Array(32) }, {
    modes: ['aead'], sizes: [16], directions: ['encrypt'], capacity: 16,
    warmup: 1, samples: 1, duration: 1, reverse: true,
    comparisons: [{ name: 'wasmVsAwasm', baseline: 'awasm', candidate: 'wasm' }]
  });
} finally {
  console.log = log;
}
// Verification visits the reference then candidate. Reversed warmup and the
// first timed pair must both begin with Wasm.
assert.deepEqual(calls.slice(0, 2), ['awasm', 'wasm']);
assert.deepEqual(streamOrder, ['awasm', 'wasm', 'awasm', 'wasm', 'awasm', 'wasm']);
