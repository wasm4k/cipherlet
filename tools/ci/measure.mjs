// Bounded CI benchmark matrix, using the same public-operation harness as local profiling.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runtimeSources } from '../runtime-sources.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
assert(process.env.CRYPTO4K_BUILD_DIR, 'Set CRYPTO4K_BUILD_DIR');
const build = resolve(process.env.CRYPTO4K_BUILD_DIR), directory = join(build, 'measurements');
const mode = process.argv[2];
assert(['quick', 'full', '--check'].includes(mode), 'Use quick, full or --check');
const metadata = JSON.parse(readFileSync(join(root, 'package.json')));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const source = createHash('sha256');
for (const name of runtimeSources(root)) source.update(name + '\0').update(readFileSync(join(root, name)));
source.update(readFileSync(join(root, 'tools/runtime-esm.mjs')));
const sourceHash = source.digest('hex');
const audit = JSON.parse(readFileSync(join(build, 'sizes.json')));
const binaries = Object.fromEntries(Object.keys(audit).sort().map(name => [name, hash(readFileSync(join(build, name + '.wasm')))]));
const summaryFile = join(directory, 'summary.json'), documentFile = join(directory, 'PERFORMANCE.md');
if (mode === '--check') {
  const summary = JSON.parse(readFileSync(summaryFile));
  assert.equal(summary.suite, 'full', 'Only full measurements belong in release packages');
  assert.equal(summary.name, metadata.name, 'Measurements belong to a different package');
  assert.equal(summary.version, metadata.version, 'Measurements belong to a different package version');
  assert.equal(summary.sourceHash, sourceHash, 'Measurements belong to different runtime sources');
  assert.deepEqual(summary.binaries, binaries, 'Measurements belong to different Wasm binaries');
  assert.equal(summary.documentHash, hash(readFileSync(documentFile)), 'Measurement document changed after generation');
  assert.equal(summary.cases.length, 84, 'Incomplete full measurement matrix');
  console.log('Verified measurements for', metadata.name + '@' + metadata.version);
  process.exit(0);
}
mkdirSync(directory, { recursive: true });
const full = mode === 'full', comparisons = 'wasmVsScalar,jsVsNoble,wasmVsAwasm';
const tasks = [
  { name: 'aes', script: 'aes', file: 'benchmark.json', modes: full ? 'ctr,cbc,gcm' : 'ctr,gcm' },
  { name: 'chacha', script: 'chacha', file: 'chacha-benchmark.json', modes: full ? 'xor,aead' : 'aead' }
];
if (full) tasks.push(
  { name: 'xchacha', script: 'chacha', file: 'xchacha-benchmark.json', modes: 'xor,aead' },
  { name: 'salsa', script: 'chacha', file: 'salsa-benchmark.json', modes: 'xor' },
  { name: 'xsalsa', script: 'chacha', file: 'xsalsa-benchmark.json', modes: 'xor,aead' },
  { name: 'wrap', script: 'extra', file: 'extra-benchmark.json', modes: 'kw,kwp', sizes: '32,256,4096' },
  { name: 'ccm-xts', script: 'extra', file: 'extra-benchmark.json', modes: 'ccm,xts',
    comparisons: 'wasmVsScalar,jsVsNative,wasmVsNative' }
);
const cases = [], references = {};
const started = performance.now();
for (const task of tasks) {
  console.log('Measure:', task.name);
  execFileSync(process.execPath, [join(root, 'bench', task.script + '.mjs')], {
    cwd: root, stdio: 'inherit', timeout: full ? 110000 : 30000,
    env: { ...process.env, BENCH_CIPHER: task.name, BENCH_MODES: task.modes,
      BENCH_COMPARE: task.comparisons || comparisons, BENCH_SIZES: task.sizes || (full ? '64,4096,65536' : '4096'),
      BENCH_DIRECTIONS: full ? 'encrypt,decrypt' : 'encrypt', BENCH_SAMPLES: '9', BENCH_MS: full ? '15' : '10',
      BENCH_WARMUP_MS: '100',
      BENCH_KEY_BITS: '256', BENCH_CAPACITY: '65536', BENCH_PATTERN: 'random', BENCH_GATE: '0', BENCH_VARIANT_GATE: '0' }
  });
  const report = JSON.parse(readFileSync(join(build, task.file)));
  writeFileSync(join(directory, task.name + '-raw.json'), JSON.stringify(report, null, 2) + '\n');
  // Raw stream reports use the same mode names for several different binaries.
  const targets = values => Object.fromEntries(Object.entries(values || {}).map(([mode, value]) =>
    [task.name + '/' + mode, value]));
  for (const [name, reference] of Object.entries(report.references)) {
    references[name] = { package: reference.package, version: reference.version,
      entries: { ...references[name]?.entries, [reference.entry]: reference.sha256 },
      backendSimd: { ...references[name]?.backendSimd, ...targets(reference.backendSimd) },
      backendHashes: { ...references[name]?.backendHashes, ...targets(reference.backendHashes) } };
  }
  assert(report.results.length > 0, task.name + ' produced no measurements');
  for (const row of report.results) {
    for (const ns of Object.values(row.ns)) assert(Number.isFinite(ns) && ns > 0, 'Invalid timing');
    // AES can select different accelerators by direction. Stream reports
    // record selection once for the whole context.
    const cipherletSimd = row.backendTargets?.cipherletSimd ?? report.selectedSimd?.wasm;
    assert.equal(typeof cipherletSimd, 'boolean', 'Missing Wasm target for ' + task.name);
    cases.push({ algorithm: task.name, mode: row.mode, direction: row.direction, bytes: row.size, ns: row.ns,
      cipherletSimd,
      comparisons: Object.fromEntries(Object.entries(row.comparisons).map(([name, comparison]) => [name, {
        median: comparison.median, lower95: comparison.lower95, upper95: comparison.upper95,
        relativeIqr: comparison.relativeIqr, baselineIqr: comparison.baselineIqr,
        candidateIqr: comparison.candidateIqr, stable: comparison.stable
      }])) });
  }
}
const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
const run = process.env.GITHUB_REPOSITORY && process.env.GITHUB_RUN_ID
  ? 'https://github.com/' + process.env.GITHUB_REPOSITORY + '/actions/runs/' + process.env.GITHUB_RUN_ID : undefined;
const environment = {
  runtime: 'Node ' + process.versions.node.split('.')[0],
  platform: process.platform,
  architecture: process.arch
};
const summary = { name: metadata.name, version: metadata.version, suite: mode, commit, run, sourceHash, binaries,
  environment,
  samples: 9, sampleMilliseconds: full ? 15 : 10, warmupMilliseconds: 100, keyBits: 256, capacity: 65536,
  elapsedSeconds: (performance.now() - started) / 1000, references, cases };
const cell = value => String(value).replace(/[|\r\n]/g, ' ');
const lines = ['# CI performance measurements', '',
  'Package: `' + metadata.name + '@' + metadata.version + '`. Source commit: `' + commit + '`.', '',
  run ? 'Generated by [the CI run](' + run + ').' : 'Generated locally; this is not a hosted CI result.', '',
  Object.values(summary.environment).filter(Boolean).map(cell).join('; ') + '.', '',
  'Serial public operations with 100 ms warmup per implementation, nine adjacent paired samples and alternating order. Each sample lasts at least ' + summary.sampleMilliseconds + ' ms. These short CI windows can include JIT tiering and are diagnostic, not an optimization gate. Keys are 256 bits; XTS uses a pair of 256-bit keys. Capacity is 65536 bytes. Fixed synthetic inputs and nonces are for measurement only.', '',
  'cipherlet retains prepared keys and reuses caller outputs. Noble and awasm use their one-shot APIs with reused outputs for CTR, CBC and stream ciphers, including authenticated streams. Their GCM, KW and KWP calls allocate outputs. Native OpenSSL comparisons include per-call setup and output allocation. Loading, compilation and key setup are excluded from cipherlet timings.', '',
  'Ratios compare paired samples from this run. A comparison is inconclusive if the ratio IQR exceeds 10%, either timing IQR exceeds 15%, or the displayed bootstrap 95% interval includes 1.00. Timing noise does not block publication.', '',
  'JS is the handwritten backend. Scalar uses scalar Wasm. Wasm enables available SIMD with scalar tails. When an operation has no accelerator, wasmVsScalar measures the same scalar kernel twice as a control. ns/op is the median time per complete call. In a comparison named A Vs B, A is the candidate, B the baseline, and a ratio above 1 favors A.', '',
  '| Algorithm / mode | Direction | Bytes | JS ns/op | Scalar ns/op | Wasm ns/op |',
  '| --- | --- | ---: | ---: | ---: | ---: |'];
for (const row of cases) lines.push('| ' + [row.algorithm + '/' + row.mode, row.direction, row.bytes,
  ...['js', 'scalar', 'wasm'].map(name => row.ns[name] === undefined ? '—' : Math.round(row.ns[name]))].join(' | ') + ' |');
lines.push('', '| Algorithm / mode | Direction | Bytes | Comparison | Speed ratio | 95% interval | Result |',
  '| --- | --- | ---: | --- | ---: | --- | --- |');
for (const row of cases) for (const [name, comparison] of Object.entries(row.comparisons)) {
  // Keep full precision in summary.json. Only claim a direction when the
  // interval in the packaged report clearly excludes parity.
  const lower = comparison.lower95.toFixed(2), upper = comparison.upper95.toFixed(2);
  let result = 'inconclusive';
  if (name === 'wasmVsScalar' && !row.cipherletSimd) result = 'same scalar kernel (control)';
  else if (comparison.stable && Number(lower) > 1) result = 'candidate faster in this run';
  else if (comparison.stable && Number(upper) < 1) result = 'candidate slower in this run';
  lines.push('| ' + [row.algorithm + '/' + row.mode, row.direction, row.bytes, name,
    comparison.median.toFixed(2) + 'x', lower + '–' + upper, result].join(' | ') + ' |');
}
lines.push('', 'Reference packages: ' + Object.values(references).map(value => '`' + value.package + '@' + value.version + '`').join(', ') + '.',
  'Native comparisons use OpenSSL ' + process.versions.openssl.split('.')[0] + '.x through Node crypto.', '',
  'Runtime source SHA-256: `' + sourceHash + '`.', '', '| Wasm binary | SHA-256 |', '| --- | --- |');
if (references.awasm?.backendSimd) lines.splice(lines.length - 4, 0,
  'awasm-noble Wasm SIMD targets by operation: ' + Object.entries(references.awasm.backendSimd)
    .map(([name, simd]) => name + ' ' + (simd ? 'SIMD' : 'scalar')).join(', ') + '.', '');
for (const [name, digest] of Object.entries(binaries)) lines.push('| ' + name + '.wasm | `' + digest + '` |');
const document = lines.join('\n') + '\n';
assert(!/\/mnt\/|\/home\/|\/Users\//.test(document), 'Local paths in generated report');
writeFileSync(documentFile, document);
summary.documentHash = hash(document);
writeFileSync(summaryFile, JSON.stringify(summary, null, 2) + '\n');
console.log('Measured', cases.length, 'cases in', summary.elapsedSeconds.toFixed(1), 'seconds');
