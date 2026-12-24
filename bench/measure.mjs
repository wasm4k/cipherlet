// Adjacent paired timings reduce sensitivity to host load and frequency drift.
// Raw samples and uncertainty belong in scratch reports, not tracked documents.
export function selectComparisons(include) {
  const all = [
    { name: 'wasmVsScalar', baseline: 'scalar', candidate: 'wasm' },
    { name: 'jsVsNoble', baseline: 'noble', candidate: 'js' },
    { name: 'wasmVsAwasm', baseline: 'awasm', candidate: 'wasm' },
    { name: 'mergedScalarVsScalar', baseline: 'scalar', candidate: 'mergedScalar' },
    { name: 'mergedScalarVsAwasm', baseline: 'awasm', candidate: 'mergedScalar' },
    { name: 'mergedScalarVsAwasmClone', baseline: 'awasmClone', candidate: 'mergedScalar' },
    { name: 'mergedScalarVsNoble', baseline: 'noble', candidate: 'mergedScalar' },
    { name: 'wasmVsAwasmStream', baseline: 'awasmStream', candidate: 'wasm' },
    { name: 'wasmVsAwasmClone', baseline: 'awasmClone', candidate: 'wasm' },
    { name: 'scalarVsAwasmClone', baseline: 'awasmClone', candidate: 'scalar' },
    { name: 'jsVsAwasmJs', baseline: 'awasmJs', candidate: 'js' },
    { name: 'jsVsAsm', baseline: 'asmcrypto', candidate: 'js' },
    { name: 'wasmVsAsm', baseline: 'asmcrypto', candidate: 'wasm' },
    { name: 'jsVsStablelib', baseline: 'stablelib', candidate: 'js' },
    { name: 'wasmVsStablelib', baseline: 'stablelib', candidate: 'wasm' },
    { name: 'wasmVsNative', baseline: 'native', candidate: 'wasm' },
    { name: 'scalarVsNative', baseline: 'native', candidate: 'scalar' },
    { name: 'jsVsNative', baseline: 'native', candidate: 'js' },
    { name: 'scalarVsAwasm', baseline: 'awasm', candidate: 'scalar' }
  ];
  if (include?.some(name => !all.some(c => c.name === name))) throw new Error('Unknown comparison');
  return include ? all.filter(c => include.includes(c.name)) : all.slice(0, 3);
}

const sorted = values => values.slice().sort((a, b) => a - b);
const quantile = (values, p) => values[Math.floor((values.length - 1) * p)];
const median = values => quantile(sorted(values), 0.5);

export function bootstrapMedianInterval(ratios) {
  const boot = [];
  let seed = 0x7351;
  for (let trial = 0; trial < 2048; trial++) {
    const sample = [];
    for (let i = 0; i < ratios.length; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      // Its low bits cycle; at power-of-two lengths modulo never repeats an
      // index within a resample. Scale the full 32-bit word instead.
      sample.push(ratios[Math.floor((seed / 4294967296) * ratios.length)]);
    }
    boot.push(median(sample));
  }
  boot.sort((a, b) => a - b);
  return [quantile(boot, 0.025), quantile(boot, 0.975)];
}

function sampleOptions(options) {
  const { samples, duration } = options;
  const warmup = options.warmup === undefined ? Math.max(250, duration * 3) : options.warmup;
  if (!Number.isInteger(samples) || samples < 1 || !Number.isFinite(duration) || duration <= 0)
    throw new Error('Use positive sample counts and durations');
  if (!Number.isFinite(warmup) || warmup <= 0) throw new Error('Use a positive warmup duration');
  return { samples, duration, warmup };
}

function timeSync(fn, milliseconds) {
  const start = performance.now(); let count = 0, elapsed;
  do {
    for (let i = 0; i < 8; i++) fn();
    count += 8; elapsed = performance.now() - start;
  } while (elapsed < milliseconds);
  return elapsed * 1e6 / count;
}

function pairedStatistics(baselineSamples, candidateSamples) {
  function spread(values) {
    const s = sorted(values);
    return (quantile(s, 0.75) - quantile(s, 0.25)) / quantile(s, 0.5);
  }
  const ratios = baselineSamples.map((value, i) => value / candidateSamples[i]);
  const [lower95, upper95] = bootstrapMedianInterval(ratios);
  const relativeIqr = spread(ratios), baselineIqr = spread(baselineSamples), candidateIqr = spread(candidateSamples);
  return {
    median: median(ratios), lower95, upper95, relativeIqr, baselineIqr, candidateIqr,
    stable: ratios.length >= 9 && relativeIqr <= 0.10 && baselineIqr <= 0.15 && candidateIqr <= 0.15,
    baselineSamples, candidateSamples
  };
}

// Browser WebCrypto returns a Promise for each message. Await completion on
// that side only; keep the synchronous candidate's ordinary call overhead.
export async function measureAsyncBaseline(baseline, candidate, comparison, options) {
  const { samples, duration, warmup } = sampleOptions(options);
  const baselineSamples = [], candidateSamples = [];
  // Opt-in trace used by the benchmark regression test, outside timed calls.
  const sampleOrder = options.captureOrder ? [] : null;
  async function timeBaseline(milliseconds) {
    const start = performance.now(); let count = 0, elapsed;
    do {
      await baseline();
      count++; elapsed = performance.now() - start;
    } while (elapsed < milliseconds);
    return elapsed * 1e6 / count;
  }
  if (options.reverse) timeSync(candidate, warmup);
  await timeBaseline(warmup);
  if (!options.reverse) timeSync(candidate, warmup);
  for (let i = 0; i < samples; i++) {
    const candidateFirst = (i % 2 === 1) !== !!options.reverse;
    if (sampleOrder) sampleOrder.push(candidateFirst ? comparison.candidate : comparison.baseline,
      candidateFirst ? comparison.baseline : comparison.candidate);
    if (!candidateFirst) baselineSamples.push(await timeBaseline(duration));
    candidateSamples.push(timeSync(candidate, duration));
    if (candidateFirst) baselineSamples.push(await timeBaseline(duration));
  }
  const result = {
    ns: { [comparison.baseline]: median(baselineSamples), [comparison.candidate]: median(candidateSamples) },
    comparisons: { [comparison.name]: pairedStatistics(baselineSamples, candidateSamples) }
  };
  if (sampleOrder) result.sampleOrder = sampleOrder;
  return result;
}

export function measureRuns(runs, options) {
  const { samples, duration, warmup } = sampleOptions(options);
  const comparisons = (options.comparisons || selectComparisons(options.include))
    .map(c => ({ ...c, baselineSamples: [], candidateSamples: [] }));
  if (!comparisons.length) throw new Error('Select at least one comparison');
  const selected = new Set(comparisons.flatMap(c => [c.baseline, c.candidate]));
  runs = runs.filter(r => selected.has(r.name));
  const byName = Object.fromEntries(runs.map(r => [r.name, r]));
  const timings = Object.fromEntries(runs.map(r => [r.name, []]));
  // Warm both implementations in alternating slices. Warming one backend
  // completely before the other can specialize shared JS call sites for the
  // second backend and bias the later paired measurements.
  const initialWarmupOrder = options.reverse ? runs.slice().reverse() : runs.slice();
  const warmupSlices = Math.max(1, Math.ceil(warmup / 20));
  const warmupSlice = warmup / warmupSlices;
  for (let slice = 0; slice < warmupSlices; slice++) {
    const order = slice % 2 === 0 ? initialWarmupOrder : initialWarmupOrder.slice().reverse();
    for (const run of order) timeSync(run.fn, warmupSlice);
  }
  for (let sample = 0; sample < samples; sample++) {
    for (let j = 0; j < comparisons.length; j++) {
      const c = comparisons[(sample + j) % comparisons.length];
      const candidateFirst = (sample % 2 === 1) !== !!options.reverse;
      const order = candidateFirst ? ['candidate', 'baseline'] : ['baseline', 'candidate'];
      for (const side of order) {
        const value = timeSync(byName[c[side]].fn, duration);
        c[side + 'Samples'].push(value); timings[c[side]].push(value);
      }
    }
  }
  const stats = {};
  for (const c of comparisons) stats[c.name] = pairedStatistics(c.baselineSamples, c.candidateSamples);
  return { ns: Object.fromEntries(Object.entries(timings).map(([name, values]) => [name, median(values)])), comparisons: stats };
}
