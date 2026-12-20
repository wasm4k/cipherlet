import assert from 'node:assert/strict';
import lib from './library.js';
import { loadSalsaModules } from '../tools/modules.mjs';
import { salsaOracle, salsaVectors, checkSalsa } from './salsa-vectors.mjs';
const modules=loadSalsaModules(process.env.CRYPTO4K_BUILD_DIR),vectors=salsaVectors();
const scalarModules={salsa:modules.salsa},simdModules=modules.salsaSimd?{...scalarModules,salsaSimd:modules.salsaSimd}:null;
const count=checkSalsa(lib,modules,vectors);
// Published TweetNaCl secretbox vectors, including an empty and partial message.
for(const row of [
  ['givKPH4F/eDcIEUZcws1+BIWqcnx35Ul4qkA7Ilxj1c=','crkCCNKADjatFscwlBoDjXw62dhwMNMp','','ebNFUe0iT6F8tkYMy5Cg2Q=='],
  ['hHMQ5Z8jKNzdADMt+jxhYF5437On2tZcokdNX4h5nxI=','qem0uDdL2JT2ObMjonw0UUqOfWTMg7le','1Q==','VJViVugBhKeaOvfSlHkTzUQ=']]) {
  const [key,nonce,input,expected]=row.map(x=>new Uint8Array(Buffer.from(x,'base64')));
  for(const backend of ['js','wasm']){const selected=backend==='wasm'&&simdModules?simdModules:scalarModules;const c=lib.createXSalsa20(key,{backend,modules:selected});const out=new Uint8Array(expected.length);c.encrypt(nonce,input,out);assert.deepEqual(out,expected);c.destroy();}
}
for(const backend of ['js','wasm']) for(const extended of [false,true]) {
  const key=new Uint8Array(32).fill(7),nonce=new Uint8Array(extended?24:8).fill(3),input=new Uint8Array(130433).fill(0x81);
  const ctx=lib[extended?'createXSalsa20':'createSalsa20'](key,{backend,modules:scalarModules,capacity:130433}),out=new Uint8Array(130433);
  for(const [lo,hi] of [[0xffffffff,0],[0xfffffffe,3],[0,0xffffffff]]) {
    ctx.xor(nonce,input,out,lo,hi);assert.deepEqual(out,salsaOracle(key,nonce,input,lo,hi));
  }
  ctx.xor(nonce,input.subarray(0,64),out,0xffffffff,0xffffffff);
  assert.throws(()=>ctx.xor(nonce,input,out,0xffffffff,0xffffffff),/counter/);
  for(const v of [-1,NaN,Infinity,1.2,4294967296]) {
    assert.throws(()=>ctx.xor(nonce,input,out,v),/counter/);assert.throws(()=>ctx.xor(nonce,input,out,0,v),/counter/);
  }
  assert.throws(()=>ctx.xor(new Uint8Array(12),input,out),/nonce/);
  assert.throws(()=>ctx.xor(nonce,new Uint8Array(130434),out),/capacity/);
  ctx.destroy();
}
for(const backend of ['js','wasm']) {
  const key=new Uint8Array(32).fill(7),nonce=new Uint8Array(24).fill(1),input=new Uint8Array(65).fill(9),out=new Uint8Array(81),expected=new Uint8Array(81);
  const c=lib.createXSalsa20(key,{backend,modules:scalarModules,capacity:65});c.encrypt(nonce,input,expected);
  out.set(nonce);c.encrypt(out.subarray(0,24),input,out);assert.deepEqual(out,expected);
  c.destroy();
}
assert.throws(()=>lib.createXSalsa20(new Uint8Array(32),{backend:'wasm',modules:{salsaSimd:new Uint8Array([0])}}));
if(simdModules) {
  const fallback=lib.createSalsa20(new Uint8Array(32),{backend:'wasm',modules:{salsa:modules.salsa,salsaSimd:new Uint8Array([0])}});
  assert.equal(fallback.simd,false);fallback.destroy();
  const accelerated=lib.createXSalsa20(new Uint8Array(32),{backend:'wasm',modules:simdModules});
  assert.equal(accelerated.simd,true);accelerated.destroy();
}
assert.throws(()=>lib.createSalsa20(new Uint8Array(16)),/key/);
assert.throws(()=>lib.createSalsa20(new Uint8Array(32),{backend:'wasm'}),/modules/);
for(const capacity of [15,-1,NaN,Infinity,0x80000000])assert.throws(()=>lib.createSalsa20(new Uint8Array(32),{capacity}),/capacity/);
console.log(`Salsa20/XSalsa20/secretbox: ${count} API checks, published vectors and 64-bit counter boundaries passed`);
