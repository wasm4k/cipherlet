// Inspect emitted contributions and the dependency graph before tree shaking.
import assert from 'node:assert/strict';
import { basename, join } from 'node:path';
import { writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

export const algorithmEntries = {
  aes: { factory: 'createAES', family: 'aes', code: ['aes', 'aes-modes'], bytes: ['aes', 'inverse', 'ctr', 'ghash'] },
  'aes-xts': { factory: 'createAESXTS', family: 'aes', code: ['aes-xts'], bytes: ['aes', 'inverse'] },
  chacha20: { factory: 'createChaCha20', family: 'chacha', code: ['chacha20'], bytes: ['chacha'] },
  xchacha20: { factory: 'createXChaCha20', family: 'chacha', code: ['xchacha20', 'chacha20'], bytes: ['chacha'] },
  salsa20: { factory: 'createSalsa20', family: 'salsa', code: ['salsa20'], bytes: ['salsa'] },
  xsalsa20: { factory: 'createXSalsa20', family: 'salsa', code: ['xsalsa20', 'salsa20'], bytes: ['salsa'] }
};

export function entryCode(entry, backend) {
  const { family, code } = algorithmEntries[entry];
  return [...code, 'buffer', 'context', family + '-' + backend,
    ...(family === 'aes' ? ['aes-sbox'] : []),
    ...(backend === 'wasm' ? ['prepare', 'wasm-instances', 'wasm-shared'] : family === 'aes' ? [] : ['poly1305-js'])];
}

export async function checkTreeShaking(esbuild, scratch) {
  const reports = {};
  const retained = result => Object.values(result.metafile.outputs).flatMap(output => Object.entries(output.inputs)
    .filter(([file, contribution]) => file !== '<stdin>' && contribution.bytesInOutput > 0).map(([file]) => file));
  const bundle = (contents, platform = 'browser', minify = false) => esbuild.build({
    stdin: { contents, resolveDir: scratch }, bundle: true, treeShaking: true,
    format: 'esm', platform, minify, write: false, metafile: true
  });
  for (const [entry, { factory, family, bytes }] of Object.entries(algorithmEntries)) for (const backend of ['wasm', 'js']) {
    const name = entry + '-' + backend, backendName = family + (backend === 'js' ? 'JS' : 'Wasm');
    const source = 'export { ' + factory + " } from 'cipherlet/" + entry + "';\n" +
      'export { ' + backendName + " } from 'cipherlet/" + family + '-' + backend + "';\n";
    const allowed = new Set(entryCode(entry, backend));
    const graphs = {};
    for (const platform of ['browser', 'node']) {
      const result = await bundle(source, platform);
      for (const file of Object.keys(result.metafile.inputs).filter(file => file !== '<stdin>')) {
        assert(file.includes('/dist/esm/'), 'Native ESM implementation: ' + file);
        assert(allowed.has(basename(file, '.mjs')), 'Unrequested code loaded by ' + name + ': ' + file);
      }
      graphs[platform] = retained(result).map(file => basename(file, '.mjs')).sort();
      assert.deepEqual(graphs[platform], [...allowed].sort(), 'Only the selected algorithm and backend contribute');
      const body = result.outputFiles[0].text;
      assert(!/require\s*\(|module\.exports|__commonJS/.test(body));
      if (backend === 'js') assert(!body.includes('WebAssembly'), 'JS consumers have no Wasm adapter');
    }
    assert.deepEqual(graphs.node, graphs.browser);
    const api = await bundle(source, 'browser', true);
    const selectedBytes = backend === 'wasm' ? bytes : [];
    const imports = selectedBytes.map((name, index) => 'import bytes' + index + " from 'cipherlet/bytes/" + name + "';\n").join('');
    const withBytes = await bundle(source + imports +
      "import unusedBytes from 'cipherlet/bytes/inverse-simd';\nexport var modules = {" +
      selectedBytes.map((name, index) => name + ': bytes' + index).join(', ') + '};\n', 'browser', true);
    assert.deepEqual(retained(withBytes).filter(file => file.includes('/bytes/'))
      .map(file => basename(file, '.mjs')).sort(), selectedBytes.slice().sort());
    writeFileSync(join(scratch, 'bundle-' + name + '.mjs'), withBytes.outputFiles[0].text);
    reports[name] = { retained: graphs.browser, apiBytes: api.outputFiles[0].contents.length,
      apiGzip: gzipSync(api.outputFiles[0].contents).length, wasm: selectedBytes,
      withWasmBytes: withBytes.outputFiles[0].contents.length, withWasmGzip: gzipSync(withBytes.outputFiles[0].contents).length };
  }
  const unused = await bundle("import { createAES } from 'cipherlet/aes';\n" +
    "import { aesJS } from 'cipherlet/aes-js';\nimport { aesWasm } from 'cipherlet/aes-wasm';\n" +
    "import unused from 'cipherlet/bytes/aes';\nexport var answer = 42;\n");
  assert.deepEqual(retained(unused), [], 'Unused APIs, backends and payloads disappear completely');
  return reports;
}
