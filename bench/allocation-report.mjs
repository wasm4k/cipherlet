// Estimated allocation volume, including collected objects; not retained memory.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

assert(process.argv.length > 2, 'Pass allocation profiles from PROFILE_ALLOC');
for (const file of process.argv.slice(2)) {
  const report = JSON.parse(readFileSync(file, 'utf8'));
  assert(report.operations > 0 && report.includesCollected, 'Use the transient-allocation profiler');
  const allocations = [];
  function visit(node, parents) {
    const frames = parents.concat(node.callFrame);
    if (node.selfSize) allocations.push({ estimatedBytes: node.selfSize,
      bytesPerOperation: node.selfSize / report.operations,
      frames: frames.slice(-5).map(f => ({ name: f.functionName || '(anonymous)', url: f.url, line: f.lineNumber + 1 })) });
    for (const child of node.children || []) visit(child, frames);
  }
  visit(report.profile.head, []);
  allocations.sort((a, b) => b.estimatedBytes - a.estimatedBytes);
  const { profile, ...metadata } = report;
  console.log(JSON.stringify({ file, ...metadata, estimatedBytes: allocations.reduce((n, a) => n + a.estimatedBytes, 0),
    allocations: allocations.slice(0, 20) }, null, 2));
}
