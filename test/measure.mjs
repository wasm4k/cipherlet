import assert from 'node:assert/strict';
import { bootstrapMedianInterval } from '../bench/measure.mjs';

// Both medians occur well above 2.5% of the time when sampling with
// replacement. Resampling without replacement would wrongly pass the 1.20 gate.
for (const length of [16, 32, 64]) {
  const ratios = new Array(length).fill(1.21);
  ratios.fill(1.14, 0, length / 2 - 1);
  assert.deepEqual(bootstrapMedianInterval(ratios), [1.14, 1.21]);
}
