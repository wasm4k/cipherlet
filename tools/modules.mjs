// Development harness loader: the build manifest excludes stale optional files.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

export function loadModules(directory) {
  const manifest = JSON.parse(readFileSync(resolve(directory, 'sizes.json'), 'utf8'));
  const names = { aes: 'aes', inverse: 'inverse', ctr: 'ctr', ghash: 'ghash' };
  if (manifest['ctr-simd']) names.ctrSimd = 'ctr-simd';
  if (manifest['forward-simd']) names.forwardSimd = 'forward-simd';
  if (manifest['inverse-simd']) names.inverseSimd = 'inverse-simd';
  return Object.fromEntries(Object.entries(names).map(([key, file]) =>
    [key, new Uint8Array(readFileSync(resolve(directory, file + '.wasm')))]));
}

export function loadAESModeModules(directory) {
  const manifest = JSON.parse(readFileSync(resolve(directory, 'sizes.json'), 'utf8'));
  const names = ['aes-ctr', 'aes-gcm', 'aes-inverse', 'aes-xts-forward', 'aes-xts-decrypt'];
  if (manifest['aes-ctr-simd']) names.push('aes-ctr-simd');
  if (manifest['aes-gcm-simd']) names.push('aes-gcm-simd');
  return Object.fromEntries(names.map(name =>
    [name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase()),
      new Uint8Array(readFileSync(resolve(directory, name + '.wasm')))]));
}

export function loadChaChaModules(directory) {
  const manifest = JSON.parse(readFileSync(resolve(directory, 'sizes.json'), 'utf8'));
  const modules = { chacha: new Uint8Array(readFileSync(resolve(directory, 'chacha.wasm'))) };
  if (manifest['chacha-simd']) modules.chachaSimd = new Uint8Array(readFileSync(resolve(directory, 'chacha-simd.wasm')));
  return modules;
}

export function loadSalsaModules(directory) {
  const manifest = JSON.parse(readFileSync(resolve(directory, 'sizes.json'), 'utf8'));
  const modules = { salsa: new Uint8Array(readFileSync(resolve(directory, 'salsa.wasm'))) };
  if (manifest['salsa-simd']) modules.salsaSimd = new Uint8Array(readFileSync(resolve(directory, 'salsa-simd.wasm')));
  return modules;
}
