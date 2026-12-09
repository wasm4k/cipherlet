// Guard the tracked snapshot independently of the generated per-release report.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runtimeSources } from './runtime-sources.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const file = join(root, 'docs/performance.md');
const command = process.argv[2] || '--check';
if (!['--check', '--reset'].includes(command) || process.argv.length > 3)
  throw new Error('Usage: node tools/performance-doc.mjs [--check | --reset]');

// A docs-only commit or a CRLF checkout does not change a measurement. A
// change to the code timed, its build, the adapters or the statistic does.
const inputs = runtimeSources(root).concat([
  'tools/build.py', 'tools/modules.mjs', 'tools/bundle.mjs', 'tools/browser.mjs',
  'tools/runtime-bundle.mjs', 'tools/runtime-esm.mjs', 'tools/ci/package.json',
  'test/library.js', 'bench/aes.mjs', 'bench/browser.mjs', 'bench/cases.mjs', 'bench/extra.mjs',
  'bench/extra-cases.mjs', 'bench/chacha.mjs', 'bench/chacha-cases.mjs', 'bench/measure.mjs',
  'bench/references.mjs', 'bench/sodium.c', 'bench/idle.py'
]);
const hash = createHash('sha256');
for (const name of inputs.sort()) {
  const text = readFileSync(join(root, name), 'utf8').replace(/\r\n/g, '\n');
  hash.update(name + '\0').update(text).update('\0');
}
const stamp = '<!-- performance-inputs: ' + hash.digest('hex') + ' -->';
const contents = existsSync(file) ? readFileSync(file, 'utf8') : '';
const stamps = contents.match(/^<!-- performance-inputs: .* -->\r?$/gm) || [];
if (stamps.length === 1 && stamps[0].trimEnd() === stamp) {
  console.log('Performance snapshot matches the current measurement inputs.');
} else if (command === '--reset') {
  writeFileSync(file, '# Performance against reference libraries and native APIs\n\n' + stamp +
    '\n\n**Not measured.** No current external comparisons are recorded for these inputs.\n');
  console.log('Cleared stale results from docs/performance.md.');
} else {
  throw new Error('Stale docs/performance.md. Run node tools/performance-doc.mjs --reset, then add results for these inputs when available.');
}
