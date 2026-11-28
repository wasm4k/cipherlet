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
// Resolve only local CommonJS dependencies without rewriting function bodies:
// intermediate transpilation can strip "use asm" or change integer coercions.
const parts = [], names = new Map();
function wrap(file) {
  if (names.has(file)) return names.get(file);
  const name = 'm' + names.size;
  names.set(file, name);
  let text = readFileSync('src/' + file, 'utf8');
  acorn.parse(text, { ecmaVersion: 5 });
  text = text.replace(/require\(['"]\.\/([a-z0-9-]+\.js)['"]\)/g, (_, dependency) => wrap(dependency));
  assert(!/\brequire\(/.test(text), 'Only local runtime modules are allowed');
  parts.push('var ' + name + ' = (function () { var module = { exports: {} }, exports = module.exports;\n' +
    text + '\nreturn module.exports; }());');
  return name;
}
const entry = wrap('index.js');
const source = "var crypto4k = (function () { 'use strict';\n" + parts.join('\n') + '\nreturn ' + entry + '; }());';
const minified = await terser.minify(source, { ecma: 5, compress: { passes: 3 }, mangle: true, format: { comments: false } });
assert(minified.code);
assert(/['"]use asm['"]/.test(minified.code), 'Preserve the integer backend directive');
acorn.parse(minified.code, { ecmaVersion: 5 });
writeFileSync(resolve(dir, 'crypto4k.js'), minified.code + '\n');
const sizes = { raw: minified.code.length, gzip: gzipSync(minified.code).length, brotli: brotliCompressSync(minified.code).length };
writeFileSync(resolve(dir, 'javascript-sizes.json'), JSON.stringify(sizes, null, 2) + '\n');
console.log('ES5 source and browser bundle validated:', sizes);
