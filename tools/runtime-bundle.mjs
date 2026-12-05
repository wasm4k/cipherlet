// Preserve the handwritten ES5 bodies and their asm.js directives when bundling.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

export function runtimeExpression(sourceDirectory, acorn, entryFile) {
  const parts = [], names = new Map();
  function wrap(file) {
    if (names.has(file)) return names.get(file);
    const name = 'm' + names.size;
    names.set(file, name);
    let source = readFileSync(file, 'utf8');
    acorn.parse(source, { ecmaVersion: 5 });
    source = source.replace(/require\(['"](\.{1,2}\/[a-z0-9/.-]+\.js)['"]\)/g,
      (_, dependency) => wrap(resolve(dirname(file), dependency)));
    assert(!/\brequire\(/.test(source), 'Only local runtime modules are allowed');
    parts.push('var ' + name + ' = (function () { var module = { exports: {} }, exports = module.exports;\n' +
      source + '\nreturn module.exports; }());');
    return name;
  }
  const entry = wrap(resolve(sourceDirectory, entryFile));
  return "(function () { 'use strict';\n" + parts.join('\n') + '\nreturn ' + entry + '; }())';
}
