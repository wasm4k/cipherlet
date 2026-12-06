// Optional SpiderMonkey shell check. Oracle generation runs in Node; all
// library calls run in the shell against the same bundle used by browsers.
import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { loadModules, loadChaChaModules, loadSalsaModules } from '../tools/modules.mjs';
import { fixture, makeRun, verifyRun } from '../bench/cases.mjs';
import { chachaVectors, checkChaCha } from './chacha-vectors.mjs';
import { salsaVectors, checkSalsa } from './salsa-vectors.mjs';
import { aesModeVectors, checkAESModes } from './aes-modes-vectors.mjs';

assert(process.env.CRYPTO4K_BUILD_DIR && process.env.SPIDERMONKEY, 'Set CRYPTO4K_BUILD_DIR and SPIDERMONKEY');
const dir = resolve(process.env.CRYPTO4K_BUILD_DIR), executable = process.env.SPIDERMONKEY;
const shell = /[\\/]/.test(executable) ? resolve(executable) : executable;
const modules = { ...loadModules(dir), ...loadChaChaModules(dir), ...loadSalsaModules(dir) };
const scratch = mkdtempSync(join(dir, 'spidermonkey-'));
function aesVectors() {
  const rows = [];
  for (const bits of [128, 192, 256]) for (const size of [0, 15, 17, 255, 256, 4097, 53249])
    for (const mode of ['ctr', 'cbc', 'gcm']) {
      const { key, iv16, iv12, input, aad } = fixture(bits, size);
      const c = createCipheriv('aes-' + bits + '-' + mode, key, mode === 'gcm' ? iv12 : iv16);
      if (mode === 'gcm') c.setAAD(aad);
      const out = [c.update(input), c.final()];
      if (mode === 'gcm') out.push(c.getAuthTag());
      rows.push({ bits, size, mode, ciphertext: [...Buffer.concat(out)] });
    }
  return rows;
}
function checkAES(lib, modules, rows) {
  let n = 0;
  const { aes, inverse, ctr, ghash } = modules;
  for (const name of ['js', 'scalar', ...(modules.ctrSimd ? ['simd'] : [])]) for (const row of rows) {
    const { key, iv16, iv12, aad, input } = fixture(row.bits, row.size), ciphertext = new Uint8Array(row.ciphertext);
    const ctx = lib.createAES(key, { backend: name === 'js' ? 'js' : 'wasm',
      modules: name === 'scalar' ? { aes, inverse, ctr, ghash } : modules, capacity: Math.max(16, row.size) });
    if (ctx.simd !== (name === 'simd')) throw new Error('Unexpected AES SIMD selection');
    for (const direction of ['encrypt', 'decrypt']) {
      const encrypt = direction === 'encrypt', expected = encrypt ? ciphertext : input;
      const run = makeRun(name, { [name]: ctx }, {}, { mode: row.mode, direction, key,
        iv: row.mode === 'gcm' ? iv12 : iv16, aad, source: encrypt ? input : ciphertext, expected });
      verifyRun(run, expected);
      n++;
    }
    ctx.destroy();
  }
  return n;
}
try {
  const checks = {}, engine = execFileSync(shell, ['--version'], { encoding: 'utf8' }).trim();
  writeFileSync(join(scratch, 'modules.json'), JSON.stringify(Object.fromEntries(Object.entries(modules).map(([k, b]) => [k, [...b]]))));
  for (const [name, check, generate] of [['aes', checkAES, aesVectors], ['chacha', checkChaCha, chachaVectors],
    ['xchacha', checkChaCha, () => chachaVectors(true)], ['salsa', checkSalsa, salsaVectors], ['aesModes', checkAESModes, aesModeVectors]]) {
    writeFileSync(join(scratch, 'vectors.json'), JSON.stringify(generate()));
    const script = [fixture, makeRun, verifyRun, check].map(fn => fn.toString()).join('\n') + `
      const modules = Object.fromEntries(Object.entries(JSON.parse(read('modules.json'))).map(([k,b]) => [k, new Uint8Array(b)]));
      print(${check.name}(cipherlet, modules, JSON.parse(read('vectors.json')), ${name === 'xchacha'}));`;
    writeFileSync(join(scratch, 'check.js'), script);
    checks[name] = Number(execFileSync(shell, ['-f', join(dir, 'cipherlet.js'), '-f', 'check.js'], { cwd: scratch, encoding: 'utf8' }).trim());
    assert(Number.isSafeInteger(checks[name]) && checks[name] > 0);
  }
  const report = { engine, checks };
  writeFileSync(join(dir, 'spidermonkey-result.json'), JSON.stringify(report, null, 2) + '\n');
  console.log(engine, checks);
} finally { rmSync(scratch, { recursive: true, force: true }); }
