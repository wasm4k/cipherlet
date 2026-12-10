import assert from 'node:assert/strict';
import { bootstrapMedianInterval, measureAsyncBaseline } from '../bench/measure.mjs';

// Both medians occur well above 2.5% of the time when sampling with
// replacement. Resampling without replacement would wrongly pass the 1.20 gate.
for (const length of [16, 32, 64]) {
  const ratios = new Array(length).fill(1.21);
  ratios.fill(1.14, 0, length / 2 - 1);
  assert.deepEqual(bootstrapMedianInterval(ratios), [1.14, 1.21]);
}

// Launching the next encryption before the previous Promise resolves would
// measure queue submission. It could also overlap the synchronous sample.
const order = [];
let pending = 0, maxPending = 0;
function mark(side) {
  if (order[order.length - 1] !== side) order.push(side);
}
const result = await measureAsyncBaseline(async () => {
  mark('native');
  maxPending = Math.max(maxPending, ++pending);
  await new Promise(resolve => setImmediate(resolve));
  pending--;
}, () => {
  assert.equal(pending, 0);
  mark('js');
}, { name: 'jsVsNative', baseline: 'native', candidate: 'js' }, { samples: 3, duration: 1, warmup: 1 });
assert.equal(maxPending, 1);
assert.deepEqual(order, ['native', 'js', 'native', 'js', 'native', 'js']);
assert.equal(result.comparisons.jsVsNative.baselineSamples.length, 3);
assert(result.ns.native > 0 && result.ns.js > 0);
