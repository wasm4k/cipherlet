// Build the browser test/benchmark harness; this aggregate is not distributed.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { gzipSync, brotliCompressSync } from 'node:zlib';
import { runtimeExpression } from './runtime-bundle.mjs';
const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir && process.env.TERSER && process.env.ACORN,
  'Set CRYPTO4K_BUILD_DIR, TERSER, and ACORN to the external tool entries');
const terser = await import(pathToFileURL(resolve(process.env.TERSER)));
const acorn = await import(pathToFileURL(resolve(process.env.ACORN)));
const source = 'var cipherlet = ' + runtimeExpression(resolve('test'), acorn, 'library.js') + ';';
const minified = await terser.minify(source, { ecma: 5, compress: { passes: 3 }, mangle: true, format: { comments: false } });
assert(minified.code);
assert(/['"]use asm['"]/.test(minified.code), 'Preserve the integer backend directive');
acorn.parse(minified.code, { ecmaVersion: 5 });
writeFileSync(resolve(dir, 'cipherlet.js'), minified.code + '\n');
const sizes = { raw: minified.code.length, gzip: gzipSync(minified.code).length, brotli: brotliCompressSync(minified.code).length };
writeFileSync(resolve(dir, 'javascript-sizes.json'), JSON.stringify(sizes, null, 2) + '\n');
console.log('ES5 source and browser bundle validated:', sizes);
