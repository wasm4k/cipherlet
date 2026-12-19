// Guard the tracked snapshot independently of the generated per-release report.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runtimeSources } from './runtime-sources.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const file = join(root, 'docs/performance.md');
const [command = '--check', buildDirectory] = process.argv.slice(2);
if (!['--check', '--reset'].includes(command) || process.argv.length > 4)
  throw new Error('Usage: node tools/performance-doc.mjs [--check | --reset] [audited-build-directory]');

// A docs-only commit or a CRLF checkout does not change a measurement. A
// change to the code timed, its build, the adapters or the statistic does.
// Instance construction and failure cleanup are outside timed cipher calls.
const inputs = runtimeSources(root).filter(name => name !== 'src/wasm-instances.js').concat([
  'tools/build.py', 'tools/modules.mjs', 'tools/bundle.mjs', 'tools/browser.mjs',
  'tools/runtime-bundle.mjs', 'tools/runtime-esm.mjs', 'tools/ci/setup.mjs',
  'tools/ci/package.json', 'tools/ci/package-lock.json',
  'test/library.js', 'test/chacha-vectors.mjs', 'test/salsa-vectors.mjs',
  'bench/aes.mjs', 'bench/browser.mjs', 'bench/cases.mjs', 'bench/extra.mjs',
  'bench/extra-cases.mjs', 'bench/chacha.mjs', 'bench/chacha-cases.mjs', 'bench/gcm-lifetime.mjs', 'bench/measure.mjs',
  'bench/references.mjs', 'bench/sodium.c', 'bench/wasm-sessions.mjs'
]);
const hash = createHash('sha256');
for (const name of inputs.sort()) {
  const text = readFileSync(join(root, name), 'utf8').replace(/\r\n/g, '\n');
  hash.update(name + '\0').update(text).update('\0');
}
const stamp = '<!-- performance-inputs: ' + hash.digest('hex') + ' -->';
const emptyPage = '# Performance against reference libraries and native APIs\n\n' + stamp +
  '\n\n**Not measured.** No current external comparisons are recorded for these inputs.\n';
const contents = existsSync(file) ? readFileSync(file, 'utf8').replace(/\r\n/g, '\n') : '';
const stamps = contents.match(/^<!-- performance-inputs: .* -->$/gm) || [];
const recorded = [...contents.matchAll(/^Wasm module set SHA-256: `([a-f0-9]{64})`\.$/gm)];
let binaryDigest;
if (buildDirectory) {
  const audit = JSON.parse(readFileSync(join(buildDirectory, 'sizes.json'), 'utf8'));
  const moduleSet = createHash('sha256');
  for (const name of Object.keys(audit).map(name => name + '.wasm').sort()) {
    const bytes = readFileSync(join(buildDirectory, name));
    moduleSet.update(name + '\0').update(createHash('sha256').update(bytes).digest());
  }
  binaryDigest = moduleSet.digest('hex');
  console.log('Wasm module set SHA-256: `' + binaryDigest + '`.');
}
const currentInputs = stamps.length === 1 && stamps[0] === stamp;
const currentBuild = recorded.length === 1 && (!binaryDigest || recorded[0][1] === binaryDigest);
if (contents === emptyPage || (currentInputs && currentBuild)) {
  console.log('Performance snapshot is current' + (contents === emptyPage ? ' (not measured).' : '.'));
} else if (command === '--reset') {
  writeFileSync(file, emptyPage);
  console.log('Cleared stale results from docs/performance.md.');
} else {
  throw new Error('Stale docs/performance.md: measurement inputs or Wasm digest differ. Run --reset with the same build directory, then add current measurements when available.');
}
