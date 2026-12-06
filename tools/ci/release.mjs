// Manual release checks and publication of the exact verified artifact; never rebuild here.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const action = process.argv[2];
const repository = 'wasm4k/cipherlet', packageName = 'cipherlet';
assert(['check', 'publish'].includes(action), 'Use check or publish');
assert.equal(process.env.GITHUB_REPOSITORY, repository, 'Release from the upstream repository');
assert.equal(process.env.GITHUB_REF, 'refs/heads/main', 'Release from main');
assert.equal(process.env.GITHUB_EVENT_NAME, 'workflow_dispatch', 'Publication requires a manual workflow');
const metadata = JSON.parse(readFileSync('package.json'));
assert.equal(metadata.name, packageName, 'Release the intended npm package');
const version = process.env.RELEASE_VERSION, tag = process.env.NPM_TAG, auth = process.env.NPM_AUTH;
assert.equal(version, metadata.version, 'Commit the requested version before dispatching');
assert(/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/.test(version), 'Invalid release version');
assert(['latest', 'next'].includes(tag), 'Invalid distribution tag');
assert(!version.includes('-') || tag === 'next', 'Prereleases require the next tag');
assert(['token', 'oidc'].includes(auth), 'Invalid npm authentication mode');
const packageSpec = packageName + '@' + version;
if (action === 'check') {
  console.log('Manual release configuration checked:', packageSpec, tag, auth);
  process.exit(0);
}
assert(process.argv[3], 'Provide the verified artifact directory');
const directory = resolve(process.argv[3]), filename = packageName + '-' + version + '.tgz';
assert.deepEqual(readdirSync(directory).sort(), ['SHA256SUMS', filename].sort(), 'Unexpected release artifacts');
const tarball = join(directory, filename), bytes = readFileSync(tarball);
const sha256 = createHash('sha256').update(bytes).digest('hex');
assert.equal(readFileSync(join(directory, 'SHA256SUMS'), 'utf8'), sha256 + '  ' + filename + '\n', 'Tarball checksum');
const extract = file => execFileSync('tar', ['-xOf', tarball, 'package/' + file], { encoding: 'utf8' });
const packed = JSON.parse(extract('package.json'));
assert.equal(packed.name, packageName); assert.equal(packed.version, version);
assert(!packed.private && !packed.scripts && !packed.dependencies, 'Unexpected package metadata');
assert.equal(packed.repository.url, 'git+https://github.com/' + repository + '.git');
const measurements = extract('PERFORMANCE.md');
assert(measurements.includes('\nPackage: `' + packageSpec + '`. '),
  'Measurements belong to another package');
assert(measurements.includes('Source commit: `' + process.env.GITHUB_SHA + '`.'), 'Measurements belong to another commit');
assert(measurements.includes('](https://github.com/' + repository + '/actions/runs/' + process.env.GITHUB_RUN_ID + ').'),
  'Measurements belong to another CI run');
function npm(args) {
  return spawnSync('npm', [...args, '--registry=https://registry.npmjs.org/'], { encoding: 'utf8', timeout: 60000 });
}
function succeed(result) {
  assert.equal(result.status, 0, result.stderr || result.stdout || String(result.error));
  return result.stdout.trim();
}
if (auth === 'token') {
  assert(process.env.NODE_AUTH_TOKEN, 'Set NPM_TOKEN in the npm environment for the first publication');
  assert.equal(succeed(npm(['whoami'])), 'myfreeer', 'Use the intended npm publishing account');
} else {
  assert(!process.env.NODE_AUTH_TOKEN, 'OIDC publication must not fall back to a token');
}
const existing = npm(['view', packageSpec, 'dist.integrity', 'dist-tags', '--json']);
if (existing.status === 0) {
  const published = JSON.parse(existing.stdout);
  assert.equal(published['dist.integrity'], 'sha512-' + createHash('sha512').update(bytes).digest('base64'),
    'This npm version already contains different bytes; choose a new version');
  assert.equal(published['dist-tags']?.[tag], version, 'Existing publication has a different distribution tag');
  console.log('Identical package already published');
} else {
  let error;
  try { error = JSON.parse(existing.stdout).error; } catch {}
  assert.equal(error?.code, 'E404', existing.stderr || 'npm lookup failed');
  succeed(npm(['publish', tarball, '--ignore-scripts', '--access=public', '--tag', tag]));
  console.log('Published', filename, 'with tag', tag);
}
