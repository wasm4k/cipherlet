// Exclusive, time-weighted V8 CPU samples. Profiles are not throughput benchmarks.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const files = process.argv.slice(2);
assert(files.length, 'Pass one or more .cpuprofile files');
for (const file of files) {
  const profile = JSON.parse(readFileSync(file, 'utf8'));
  const nodes = new Map(profile.nodes.map(node => [node.id, node.callFrame]));
  assert(profile.samples.length === profile.timeDeltas.length, 'Incomplete profile');
  const functions = new Map(), groups = new Map();
  let total = 0;
  for (let i = 0; i < profile.samples.length; i++) {
    const frame = nodes.get(profile.samples[i]), time = profile.timeDeltas[i];
    assert(frame && time >= 0, 'Invalid CPU sample');
    const name = frame.functionName || '(anonymous)', url = frame.url || '';
    const key = JSON.stringify([name, url, frame.lineNumber, frame.columnNumber]);
    const record = functions.get(key) || { name, url, line: frame.lineNumber + 1, microseconds: 0 };
    record.microseconds += time; functions.set(key, record); total += time;
    const group = url.startsWith('wasm://') ? 'wasm' : name === 'js-to-wasm' ? 'boundary' :
      name === '(garbage collector)' ? 'gc' :
      name[0] === '(' && !url ? 'engine' : /(?:^|\/)buffer\.js$/.test(url) ? 'jsTransfers' : 'otherJS';
    groups.set(group, (groups.get(group) || 0) + time);
  }
  assert(total > 0, 'Empty CPU profile');
  const percent = time => Number((100 * time / total).toFixed(2));
  console.log(JSON.stringify({ file, sampledMilliseconds: total / 1000,
    groups: Object.fromEntries([...groups].map(([name, time]) => [name, percent(time)])),
    functions: [...functions.values()].sort((a, b) => b.microseconds - a.microseconds).slice(0, 20)
      .map(({ microseconds, ...frame }) => ({ ...frame, percent: percent(microseconds) })) }, null, 2));
}
