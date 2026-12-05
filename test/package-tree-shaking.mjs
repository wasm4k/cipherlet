// Check emitted code contributions, not just the files a bundler visits.
import assert from 'node:assert/strict';
import { basename, join } from 'node:path';
import { writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

export const algorithmEntries = {
  aes: { factory: 'createAES', code: ['aes', 'aes-modes', 'js'], bytes: ['aes', 'inverse', 'ctr', 'ghash'] },
  'aes-xts': { factory: 'createAESXTS', code: ['xts', 'js'], bytes: ['aes', 'inverse'] },
  chacha20: { factory: 'createChaCha20', code: ['chacha', 'chacha-js', 'poly1305-js'], bytes: ['chacha'] },
  xchacha20: { factory: 'createXChaCha20', code: ['chacha', 'chacha-js', 'poly1305-js'], bytes: ['chacha'] },
  salsa20: { factory: 'createSalsa20', code: ['salsa', 'salsa-js', 'poly1305-js'], bytes: ['salsa'] },
  xsalsa20: { factory: 'createXSalsa20', code: ['salsa', 'salsa-js', 'poly1305-js'], bytes: ['salsa'] },
  prepare: { factory: 'prepareModules', code: [], bytes: [] }
};

export async function checkTreeShaking(esbuild, scratch) {
  const reports = {};
  const retained = result => Object.values(result.metafile.outputs).flatMap(output => Object.entries(output.inputs)
    .filter(([file, contribution]) => file !== '<stdin>' && contribution.bytesInOutput > 0).map(([file]) => file));
  async function bundle(contents, platform = 'browser', minify = false) {
    return esbuild.build({ stdin: { contents, resolveDir: scratch }, bundle: true, treeShaking: true,
      format: 'esm', platform, minify, write: false, metafile: true });
  }
  for (const [entry, { factory, code, bytes }] of Object.entries(algorithmEntries)) {
    const allowed = new Set(['index', entry, 'wasm', ...(entry === 'prepare' ? [] : ['buffer']), ...code]);
    const bodies = {};
    for (const platform of ['browser', 'node']) for (const subpath of ['', '/' + entry]) {
      const result = await bundle("export { " + factory + " } from 'crypto-4k" + subpath + "';\n", platform);
      const contributing = retained(result);
      assert(contributing.length > 0);
      for (const file of contributing) {
        assert(file.includes('/dist/esm/') && !file.includes('/bytes/'), 'Native ESM code only: ' + file);
        assert(allowed.has(basename(file, '.mjs')), 'Unrelated algorithm retained by ' + entry + ': ' + file);
      }
      for (const dependency of code) assert(contributing.some(file => file.endsWith('/' + dependency + '.mjs')));
      assert(!/require\s*\(|module\.exports|__commonJS/.test(result.outputFiles[0].text));
      bodies[platform + subpath] = contributing.map(file => basename(file)).sort();
    }
    assert.deepEqual(bodies.browser, bodies['browser/' + entry], 'Root and subpath retain the same code');
    assert.deepEqual(bodies.node, bodies.browser, 'Node and browser use the same native ESM graph');
    const apiOnly = await bundle("export { " + factory + " } from 'crypto-4k';\n", 'browser', true);
    const byteImports = bytes.map((name, index) => "import bytes" + index + " from 'crypto-4k/bytes/" + name + "';");
    // An unused payload import must disappear together with its decoder call.
    const source = "export { " + factory + " } from 'crypto-4k';\n" + byteImports.join('\n') +
      "\nimport unusedBytes from 'crypto-4k/bytes/inverse-simd';\nexport var modules = {" +
      bytes.map((name, index) => name + ': bytes' + index).join(', ') + '};\n';
    const withBytes = await bundle(source, 'browser', true);
    const byteFiles = retained(withBytes).filter(file => file.includes('/bytes/')).map(file => basename(file, '.mjs')).sort();
    assert.deepEqual(byteFiles, bytes.slice().sort(), 'Only requested Wasm payloads survive');
    writeFileSync(join(scratch, 'bundle-' + entry + '.mjs'), withBytes.outputFiles[0].text);
    reports[entry] = { retained: bodies.browser, apiBytes: apiOnly.outputFiles[0].contents.length,
      apiGzip: gzipSync(apiOnly.outputFiles[0].contents).length, wasm: byteFiles,
      withWasmBytes: withBytes.outputFiles[0].contents.length, withWasmGzip: gzipSync(withBytes.outputFiles[0].contents).length };
  }
  const unused = await bundle("import { createAES, createChaCha20 } from 'crypto-4k';\n" +
    "import unused from 'crypto-4k/bytes/aes';\nexport var answer = 42;\n");
  assert.deepEqual(retained(unused), [], 'Unused APIs and payloads disappear completely');
  return reports;
}
