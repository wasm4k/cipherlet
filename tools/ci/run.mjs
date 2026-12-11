// One serial suite per runner; benchmark children never compete with tests.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const suite = process.argv[2];
assert(['quick', 'full'].includes(suite), 'Use quick or full');
assert(process.env.CRYPTO4K_BUILD_DIR, 'Set CRYPTO4K_BUILD_DIR');
const build = resolve(process.env.CRYPTO4K_BUILD_DIR);
mkdirSync(build, { recursive: true });
const full = suite === 'full', started = Date.now(), steps = [];
// Reserve time for setup, artifact upload and (on release) the separate publisher.
const budget = Number(process.env.CRYPTO4K_SUITE_SECONDS || (full ? 390 : 180));
assert(Number.isFinite(budget) && budget > 0, 'Invalid suite budget');
function run(name, command, args, extra = {}) {
  const remaining = budget * 1000 - (Date.now() - started);
  assert(remaining > 0, 'CI suite exceeded its budget before ' + name);
  console.log('\n' + name);
  const start = Date.now();
  execFileSync(command, args, { cwd: root, stdio: 'inherit', timeout: remaining,
    env: { ...process.env, ...extra } });
  steps.push({ name, seconds: (Date.now() - start) / 1000 });
}
run('Build and structural audit', process.env.PYTHON || 'python3', ['tools/build.py', '--features=simd128']);
run('Current performance documentation', process.execPath, ['tools/performance-doc.mjs', '--check', build]);
run('Publication guards (simulated npm)', process.execPath, ['test/ci.mjs']);
run('Paired benchmark intervals', process.execPath, ['test/measure.mjs']);
for (const name of full ? ['aes', 'chacha', 'salsa', 'aes-modes', 'runtime', 'instances', 'wasm-sessions'] : ['aes', 'runtime', 'instances', 'wasm-sessions']) {
  run('Correctness: ' + name, process.execPath, ['test/' + name + '.mjs']);
}
if (full) {
  run('Browser test bundle', process.execPath, ['tools/bundle.mjs']);
  run('Browser correctness and SubtleCrypto', process.execPath, ['test/browser.mjs']);
  const fuzzSeed = process.env.FUZZ_SEED || createHash('sha256')
    .update([process.env.GITHUB_SHA || 'local', process.env.GITHUB_RUN_ID || '', process.env.GITHUB_RUN_ATTEMPT || ''].join(':'))
    .digest().readUInt32LE(0).toString();
  run('Differential fuzzing', process.execPath, ['test/fuzz.mjs'], { FUZZ_MS: '30000', FUZZ_SEED: fuzzSeed });
}
run('Public-operation measurements', process.execPath, ['tools/ci/measure.mjs', suite]);
run('Pack audited binaries', process.execPath, ['tools/package.mjs', '--from-build', ...(full ? ['--with-measurements'] : [])]);
run('Installed package, types, tree shaking and browser CSP', process.execPath, ['test/package.mjs'],
  { CRYPTO4K_REQUIRE_MEASUREMENTS: full ? '1' : '0' });
const metadata = JSON.parse(readFileSync(join(root, 'package.json')));
const filename = metadata.name + '-' + metadata.version + '.tgz';
const digest = createHash('sha256').update(readFileSync(join(build, 'release', filename))).digest('hex');
writeFileSync(join(build, 'release/SHA256SUMS'), digest + '  ' + filename + '\n');
const result = { suite, seconds: (Date.now() - started) / 1000, steps, tarball: filename, sha256: digest };
writeFileSync(join(build, 'ci-result.json'), JSON.stringify(result, null, 2) + '\n');
const summary = 'CI ' + suite + ' suite passed in ' + result.seconds.toFixed(1) + ' seconds.\n\n' +
  '| Check | Seconds |\n| --- | ---: |\n' + steps.map(step => '| ' + step.name + ' | ' + step.seconds.toFixed(1) + ' |').join('\n') + '\n';
console.log(summary);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
