// Exclusive, time-weighted V8 CPU samples. Profiles are not throughput benchmarks.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Session } from 'node:inspector/promises';
import { join } from 'node:path';
import { parseArgs } from 'node:util';

// Run only in the report process. Map V8's anonymous Wasm frames to exports
// of the exact audited build, without enabling the debugger during sampling.
async function wasmExports(directory) {
  const manifest = JSON.parse(readFileSync(join(directory, 'sizes.json'), 'utf8'));
  const labels = new Map(), debuggerSession = new Session();
  let script;
  debuggerSession.connect();
  debuggerSession.on('Debugger.scriptParsed', ({ params }) => {
    if (params.scriptLanguage === 'WebAssembly') script = params;
  });
  try {
    await debuggerSession.post('Debugger.enable');
    for (const [name, { memoryMinPages: pages }] of Object.entries(manifest)) {
      const bytes = readFileSync(join(directory, name + '.wasm'));
      if (!WebAssembly.validate(bytes)) continue;
      script = undefined;
      const module = new WebAssembly.Module(bytes);
      if (!script) continue;
      const { scriptId, url } = script;
      const { bytecode } = await debuggerSession.post('Debugger.getScriptSource', { scriptId });
      if (!bytecode || !bytes.equals(Buffer.from(bytecode, 'base64'))) continue;
      const memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
      const instance = new WebAssembly.Instance(module, { e: { m: memory } });
      const functions = new Map();
      for (const [symbol, value] of Object.entries(instance.exports)) {
        if (typeof value === 'function' && /^\d+$/.test(value.name))
          functions.set('wasm-function[' + value.name + ']', name + '.' + symbol);
      }
      labels.set(url, functions);
    }
  } finally { debuggerSession.disconnect(); }
  return labels;
}

function sampleGroup(name, url) {
  if (name === '(garbage collector)') return 'gc';
  // V8 can attribute an entire asm.js loop to a js-to-wasm entry frame.
  if (/^(?:js-to-wasm|wasm-to-js)(?::|$)/.test(name))
    return url.endsWith('/src/aes-js.js') ? 'asmJsEntry' : 'boundary';
  if (url.startsWith('wasm://')) return 'wasm';
  if (!url && (name === 'Instance' || name === 'Memory')) return 'nativeConstruction';
  if (!url) return 'engineOrUnknown';
  if (url.endsWith('/src/buffer.js'))
    return ['load', 'copy', 'shift', 'source'].includes(name) ? 'jsTransfers' : 'bufferSetup';
  if (url.endsWith('/bench/profile.mjs') || url.startsWith('node:')) return 'harnessOrNode';
  return 'otherJS';
}

const { values, positionals: files } = parseArgs({
  options: { 'aes-lifetime': { type: 'boolean' }, 'wasm-dir': { type: 'string' } }, allowPositionals: true
});
const lifetime = values['aes-lifetime'];
assert(files.length, 'Pass one or more .cpuprofile files');
const labels = values['wasm-dir'] ? await wasmExports(values['wasm-dir']) : new Map();
for (const file of files) {
  const profile = JSON.parse(readFileSync(file, 'utf8'));
  const nodes = new Map(profile.nodes.map(node => [node.id, node]));
  assert(profile.samples.length === profile.timeDeltas.length, 'Incomplete profile');
  const functions = new Map(), groups = new Map();
  const phases = new Map(), phaseTimes = new Map();
  if (lifetime) {
    function visit(node, phase) {
      const { functionName, url } = node.callFrame;
      if (url.endsWith('/src/aes.js') && ['createAES', 'gcmEncrypt', 'destroy'].includes(functionName))
        phase = functionName;
      if (functionName === '(garbage collector)') phase = 'gc';
      phases.set(node.id, phase);
      for (const child of node.children || []) visit(nodes.get(child), phase);
    }
    visit(profile.nodes.find(node => node.callFrame.functionName === '(root)'), 'other');
  }
  let total = 0;
  for (let i = 0; i < profile.samples.length; i++) {
    const id = profile.samples[i], frame = nodes.get(id)?.callFrame, time = profile.timeDeltas[i];
    assert(frame && time >= 0, 'Invalid CPU sample');
    if (lifetime) {
      const phase = phases.get(id);
      phaseTimes.set(phase, (phaseTimes.get(phase) || 0) + time);
    }
    const name = frame.functionName || '(anonymous)', url = frame.url || '';
    const key = JSON.stringify([name, url, frame.lineNumber, frame.columnNumber]);
    const record = functions.get(key) || { name, url, line: frame.lineNumber + 1,
      wasmExport: labels.get(url)?.get(name), microseconds: 0 };
    record.microseconds += time; functions.set(key, record); total += time;
    const group = sampleGroup(name, url);
    groups.set(group, (groups.get(group) || 0) + time);
  }
  assert(total > 0, 'Empty CPU profile');
  const percent = time => Number((100 * time / total).toFixed(2));
  console.log(JSON.stringify({ file, sampledMilliseconds: total / 1000,
    groups: Object.fromEntries([...groups].map(([name, time]) => [name, percent(time)])),
    aesLifetime: lifetime ? Object.fromEntries([...phaseTimes].map(([name, time]) => [name, percent(time)])) : undefined,
    functions: [...functions.values()].sort((a, b) => b.microseconds - a.microseconds).slice(0, 20)
      .map(({ microseconds, ...frame }) => ({ ...frame, percent: percent(microseconds) })) }, null, 2));
}
