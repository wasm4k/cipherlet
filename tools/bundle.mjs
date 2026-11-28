// Optional browser packaging; dependencies are supplied by the developer.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { gzipSync, brotliCompressSync } from 'node:zlib';
const dir = process.env.CRYPTO4K_BUILD_DIR;
assert(dir && process.env.TERSER && process.env.ACORN,
  'Set CRYPTO4K_BUILD_DIR, TERSER, and ACORN to the external tool entries');
const terser = await import(pathToFileURL(resolve(process.env.TERSER)));
const acorn = await import(pathToFileURL(resolve(process.env.ACORN)));
// These two CommonJS files have one dependency. Wrap them directly so an
// intermediate bundler cannot strip "use asm" or rewrite integer coercions.
const fallback = readFileSync('src/js.js', 'utf8'), entry = readFileSync('src/index.js', 'utf8');
const dependency = "var jsCore = require('./js.js');";
assert(entry.includes(dependency) && (entry.match(/\brequire\(/g) || []).length === 1);
assert(!/\brequire\(/.test(fallback), 'Update the wrapper when adding dependencies');
const source = "var crypto4k = (function () { 'use strict'; var module = { exports: {} };\n" +
  fallback + '\nvar jsCore = module.exports, exports = {};\n' +
  entry.replace(dependency, '') + '\nreturn exports; }());';
const minified = await terser.minify(source, { ecma: 5, compress: { passes: 3 }, mangle: true, format: { comments: false } });
assert(minified.code);
assert(/['"]use asm['"]/.test(minified.code), 'Preserve the integer backend directive');
for (const name of ['src/index.js', 'src/js.js']) acorn.parse(readFileSync(name, 'utf8'), { ecmaVersion: 5 });
acorn.parse(minified.code, { ecmaVersion: 5 });
writeFileSync(resolve(dir, 'crypto4k.js'), minified.code + '\n');
const sizes = { raw: minified.code.length, gzip: gzipSync(minified.code).length, brotli: brotliCompressSync(minified.code).length };
writeFileSync(resolve(dir, 'javascript-sizes.json'), JSON.stringify(sizes, null, 2) + '\n');
console.log('ES5 source and browser bundle validated:', sizes);
