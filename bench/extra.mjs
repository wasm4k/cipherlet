// KW/KWP reference comparisons and CCM/XTS native context. Runtime remains synchronous.
import assert from 'node:assert/strict';
import { launchBrowser } from '../tools/browser.mjs';
import { createCipheriv, createDecipheriv } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import lib from '../test/library.js';
import { loadModules } from '../tools/modules.mjs';
import { fixture } from './cases.mjs';
import { runExtra } from './extra-cases.mjs';
import { referenceMetadata } from './references.mjs';
const dir=process.env.CRYPTO4K_BUILD_DIR, browserMode=process.argv.includes('--browser');
assert(dir,'Set CRYPTO4K_BUILD_DIR');
const modes=(process.env.BENCH_MODES||'kw,kwp').split(',');
assert(modes.every(m=>['kw','kwp','ccm','xts'].includes(m)));
const all=[{name:'jsVsNoble',baseline:'noble',candidate:'js'}, {name:'wasmVsAwasm',baseline:'awasm',candidate:'wasm'},
  {name:'scalarVsAwasm',baseline:'awasm',candidate:'scalar'}, {name:'scalarVsNative',baseline:'native',candidate:'scalar'},
  {name:'wasmVsScalar',baseline:'scalar',candidate:'wasm'},
  {name:'wasmVsNative',baseline:'native',candidate:'wasm'}, {name:'jsVsNative',baseline:'native',candidate:'js'}];
const select=(process.env.BENCH_COMPARE||(modes.some(m=>m==='ccm'||m==='xts')?'wasmVsNative':'jsVsNoble,wasmVsAwasm')).split(',');
assert(select.every(n=>all.some(c=>c.name===n)),'Unknown comparison');
const comparisons=all.filter(c=>select.includes(c.name)),names=[...new Set(comparisons.flatMap(c=>[c.baseline,c.candidate]))];
assert(!browserMode||!names.includes('native'),'Native OpenSSL timing is Node-only');
assert(!modes.some(m=>m==='ccm'||m==='xts')||!names.some(n=>n==='noble'||n==='awasm'),'These references have no CCM/XTS implementation');
const options={modes,comparisons,samples:+(process.env.BENCH_SAMPLES||15),duration:+(process.env.BENCH_MS||100),
  warmup:process.env.BENCH_WARMUP_MS===undefined?undefined:Number(process.env.BENCH_WARMUP_MS),
  reverse:process.env.BENCH_REVERSE==='1',
  keyBits:+(process.env.BENCH_KEY_BITS||256),
  sizes:(process.env.BENCH_SIZES||'32,256,4096').split(',').map(Number),directions:(process.env.BENCH_DIRECTIONS||'encrypt,decrypt').split(',')};
assert((modes.includes('xts')?[128,256]:[128,192,256]).includes(options.keyBits),'AES key bits');
options.capacity=+(process.env.BENCH_CAPACITY||Math.max(...options.sizes));
assert(options.capacity>=Math.max(...options.sizes)&&options.sizes.every(n=>Number.isInteger(n)&&n>=16));
assert(options.directions.every(d=>d==='encrypt'||d==='decrypt'));
function native({mode,direction,key,iv,aad,source}) {
  const wrap=mode==='kw'||mode==='kwp';
  const name=wrap?'id-aes'+key.length*8+'-wrap'+(mode==='kwp'?'-pad':''):'aes-'+key.length*(mode==='xts'?4:8)+'-'+mode;
  const nonce=wrap?(mode==='kw'?Buffer.alloc(8,166):Buffer.from('a65959a6','hex')):iv;
  const cipher=(direction==='encrypt'?createCipheriv:createDecipheriv)(name,key,nonce,mode==='ccm'?{authTagLength:16}:undefined);
  if(mode==='ccm') {
    if(direction==='decrypt'){cipher.setAuthTag(source.subarray(-16));source=source.subarray(0,-16);}
    cipher.setAAD(aad,{plaintextLength:source.length});
  }
  const chunks=[cipher.update(source),cipher.final()];if(mode==='ccm'&&direction==='encrypt')chunks.push(cipher.getAuthTag());
  return new Uint8Array(Buffer.concat(chunks));
}
const vectors={},entries={},modules=loadModules(dir);
for(const mode of modes)for(const size of options.sizes){const f=fixture(mode==='xts'?options.keyBits*2:options.keyBits,size);vectors[mode+'-'+size]=native({mode,direction:'encrypt',key:f.key,iv:mode==='ccm'?f.iv12:f.iv16,aad:f.aad,source:f.input});}
if(names.includes('noble'))entries.noble={entry:resolve(process.env.NOBLE_CIPHERS||'references/noble-ciphers/src/aes.ts')};
if(names.includes('awasm')){assert(process.env.AWASM_NOBLE);entries.awasm={entry:resolve(process.env.AWASM_NOBLE),backends:{kw:'aes_kw',kwp:'aes_kwp'}};}
const references=referenceMetadata(entries);
let results,engine;
if(!browserMode){const libraries={lib,native};for(const [name,e] of Object.entries(entries))libraries[name]=await import(pathToFileURL(e.entry));results=runExtra(libraries,modules,vectors,options);engine=process.version;}
else {
  const esbuild=await import(pathToFileURL(process.env.ESBUILD));
  const resources={'/lib.js':readFileSync(join(dir,'cipherlet.js'))};
  for(const [name,e] of Object.entries({...entries,helpers:{entry:resolve('bench/extra-cases.mjs')}}))resources['/'+name+'.js']=(await esbuild.build({entryPoints:[e.entry],bundle:true,format:'iife',globalName:name,write:false,tsconfigRaw:{}})).outputFiles[0].text;
  const html='<!doctype html>'+Object.keys(resources).map(p=>'<script src="'+p+'"></script>').join('');
  const server=createServer((req,res)=>{res.setHeader('Content-Type',resources[req.url]?'text/javascript':'text/html');res.end(resources[req.url]||html);});
  await new Promise(r=>server.listen(0,'127.0.0.1',r));const tmp=join(dir,'browser-extra');mkdirSync(tmp,{recursive:true});
  const browser=await launchBrowser(tmp);
  try{const page=await browser.newPage();page.on('console',m=>console.log(m.text()));await page.goto('http://127.0.0.1:'+server.address().port);
    const report=await page.evaluate(({bytes,vs,options})=>{const modules=Object.fromEntries(Object.entries(bytes).map(([k,v])=>[k,new Uint8Array(v)])),vectors=Object.fromEntries(Object.entries(vs).map(([k,v])=>[k,new Uint8Array(v)]));
      return {engine:navigator.userAgent,results:helpers.runExtra({lib:cipherlet,noble:globalThis.noble,awasm:globalThis.awasm},modules,vectors,options)};
    },{bytes:Object.fromEntries(Object.entries(modules).map(([k,v])=>[k,[...v]])),vs:Object.fromEntries(Object.entries(vectors).map(([k,v])=>[k,[...v]])),options});results=report.results;engine=report.engine;
  }finally{await browser.close();server.close();}
}
writeFileSync(join(dir,'extra-'+(browserMode?'browser-':'')+'benchmark.json'),JSON.stringify({engine,openssl:names.includes('native')?process.versions.openssl:undefined,options,references,
  policy:'warm complete public operations; cipherlet retains keys and reuses outputs; references/native include per-message setup and output allocation',results},null,2)+'\n');
if(process.env.BENCH_GATE==='1'&&results.some(r=>Object.values(r.comparisons).some(c=>!c.stable||c.lower95<=1)))process.exitCode=1;
if(process.env.BENCH_VARIANT_GATE==='1') {
  assert(select.includes('wasmVsScalar'),'Variant gate requires wasmVsScalar');
  const selected=results.filter(r=>r.size>=4096);assert(selected.length,'Variant gate requires inputs of at least 4096 bytes');
  if(selected.some(r=>!r.comparisons.wasmVsScalar.stable||r.comparisons.wasmVsScalar.lower95<1.2))process.exitCode=1;
}
