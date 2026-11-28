// Optional browser packaging; dependencies are supplied by the developer.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { gzipSync, brotliCompressSync } from 'node:zlib';
const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir && process.env.ESBUILD && process.env.TERSER && process.env.ACORN,
  'Set CRYPTO4K_BUILD_DIR, ESBUILD, TERSER, and ACORN to the external tool entries');
const esbuild = await import(pathToFileURL(resolve(process.env.ESBUILD)));
const terser = await import(pathToFileURL(resolve(process.env.TERSER)));
const acorn = await import(pathToFileURL(resolve(process.env.ACORN)));
const result = await esbuild.build({ entryPoints: ['src/index.js'], bundle: true, write: false, format: 'iife', globalName: 'crypto4k', target: 'es5', legalComments: 'none' });
const minified = await terser.minify(result.outputFiles[0].text, { ecma: 5, compress: { passes: 3 }, mangle: true, format: { comments: false } });
assert(minified.code);
for (const name of ['src/index.js', 'src/js.js']) acorn.parse(readFileSync(name, 'utf8'), { ecmaVersion: 5 });
acorn.parse(minified.code, { ecmaVersion: 5 });
writeFileSync(resolve(dir, 'crypto4k.js'), minified.code + '\n');
const sizes = { raw: minified.code.length, gzip: gzipSync(minified.code).length, brotli: brotliCompressSync(minified.code).length };
writeFileSync(resolve(dir, 'javascript-sizes.json'), JSON.stringify(sizes, null, 2) + '\n');
console.log('ES5 source and browser bundle validated:', sizes);
