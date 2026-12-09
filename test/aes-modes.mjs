import assert from 'node:assert/strict';
import { randomBytes, webcrypto, createCipheriv } from 'node:crypto';
import lib from './library.js';
import { loadModules } from '../tools/modules.mjs';
import { aesModeVectors, checkAESModes } from './aes-modes-vectors.mjs';
const modules=loadModules(process.env.CRYPTO4K_BUILD_DIR),vectors=aesModeVectors();
const checks=checkAESModes(lib,modules,vectors);
let subtleChecks=0;
for(const bytes of [16,24,32]) {
  const key=randomBytes(bytes),imported=await webcrypto.subtle.importKey('raw',key,'AES-KW',false,['wrapKey','unwrapKey']);
  for(const backend of ['js','wasm']) for(const n of [16,24,32]) {
    const raw=randomBytes(n),wrappedKey=await webcrypto.subtle.importKey('raw',raw,'AES-GCM',true,['encrypt']);
    const expected=new Uint8Array(await webcrypto.subtle.wrapKey('raw',wrappedKey,imported,'AES-KW'));
    const c=lib.createAES(key,{backend,modules,capacity:n}),out=new Uint8Array(n+8),plain=new Uint8Array(n);
    c.kwWrap(raw,out);assert.deepEqual(out,expected);
    const unwrapped=await webcrypto.subtle.unwrapKey('raw',out,imported,'AES-KW','AES-GCM',true,['encrypt']);
    assert.deepEqual(new Uint8Array(await webcrypto.subtle.exportKey('raw',unwrapped)),new Uint8Array(raw));
    assert.equal(c.kwUnwrap(expected,plain),n);assert.deepEqual(plain,new Uint8Array(raw));c.destroy();subtleChecks+=3;
  }
}
for(const backend of ['js','wasm']) {
  const key=randomBytes(32),c=lib.createAES(key,{backend,modules,capacity:65536}),nonce=randomBytes(13),out=new Uint8Array(65552);
  assert.throws(()=>c.ccmEncrypt(nonce,new Uint8Array(65536),out),/message length/);
  for(const n of [6,14,16])assert.throws(()=>c.ccmEncrypt(new Uint8Array(n),new Uint8Array(),out),/nonce/);
  for(const t of [0,8,24,40,56,120,136,NaN,Infinity]) {
    assert.throws(()=>c.ccmEncrypt(nonce,new Uint8Array(),out,undefined,t),/tag/);
    assert.throws(()=>c.ccmDecrypt(nonce,new Uint8Array(16),out,undefined,t),/tag/);
  }
  for(const n of [0,1,8,15,17])assert.throws(()=>c.kwWrap(new Uint8Array(n),out),/length/);
  assert.throws(()=>c.kwpWrap(new Uint8Array(),out),/length/);
  for(const mode of ['kw','kwp'])for(const n of [0,1,15,17])assert.throws(()=>c[mode+'Unwrap'](new Uint8Array(n),out),/length/);
  // Correctly AES-encrypted but invalid KWP length/padding fields.
  for(const length of [0,1,7,9]) {
    const block=Buffer.alloc(16);block.set(Buffer.from('a65959a6','hex'));block.writeUInt32BE(length,4);block[15]=0x81;
    const enc=createCipheriv('aes-256-ecb',key,null);enc.setAutoPadding(false);const bad=Buffer.concat([enc.update(block),enc.final()]);
    out.fill(91);assert.equal(c.kwpUnwrap(bad,out),-1);assert(out.every(x=>x===91));
  }
  // Largest two-byte CCM length, and AAD overlapping the destination.
  const maximum=randomBytes(65535),sealed=new Uint8Array(65551),plainMax=new Uint8Array(65535);
  c.ccmEncrypt(nonce,maximum,sealed);assert.equal(c.ccmDecrypt(nonce,sealed,plainMax),maximum.length);
  const nativeMax=createCipheriv('aes-256-ccm',key,nonce,{authTagLength:16});nativeMax.setAAD(new Uint8Array(),{plaintextLength:maximum.length});
  assert.deepEqual(sealed,new Uint8Array(Buffer.concat([nativeMax.update(maximum),nativeMax.final(),nativeMax.getAuthTag()])));
  assert.deepEqual(plainMax,new Uint8Array(maximum));
  const shared=new Uint8Array(10003).fill(27),smallInput=randomBytes(17),expectedAAD=new Uint8Array(33);
  c.ccmEncrypt(nonce,smallInput,expectedAAD,shared);c.ccmEncrypt(nonce,smallInput,shared,shared);
  assert.deepEqual(shared.subarray(0,33),expectedAAD);
  // CCM context interleaved with GCM must preserve GCM's hash key tables.
  const input=randomBytes(17),gcm=new Uint8Array(33),again=new Uint8Array(33);
  c.gcmEncrypt(nonce,input,gcm);c.ccmEncrypt(nonce,input,out);c.gcmEncrypt(nonce,input,again);assert.deepEqual(again,gcm);c.destroy();
  for(const capacity of [16,17,23,31]) {
    const small=lib.createAES(key,{backend,modules,capacity}),input=randomBytes(capacity),wrapped=new Uint8Array(Math.ceil(capacity/8)*8+8),plain=new Uint8Array(wrapped.length-8);
    small.kwpWrap(input,wrapped);assert.equal(small.kwpUnwrap(wrapped,plain),capacity);assert.deepEqual(plain.subarray(0,capacity),new Uint8Array(input));small.destroy();
  }
  // Integrity-preserving key wrapping is bounded by the in-place window.
  const bounded=lib.createAES(key,{backend,modules,capacity:1048576,gcm:false});
  assert.equal(bounded.wrapCapacity,53240);
  for(const mode of ['kw','kwp']) {
    const input=randomBytes(53240),wrapped=new Uint8Array(53248),plain=new Uint8Array(53240);
    const oracle=createCipheriv('id-aes256-wrap'+(mode==='kwp'?'-pad':''),key,
      mode==='kwp'?Buffer.from('a65959a6','hex'):Buffer.alloc(8,166));
    bounded[mode+'Wrap'](input,wrapped);
    assert.deepEqual(wrapped,new Uint8Array(Buffer.concat([oracle.update(input),oracle.final()])));
    assert.equal(bounded[mode+'Unwrap'](wrapped,plain),input.length);assert.deepEqual(plain,new Uint8Array(input));
    plain.fill(91);wrapped[wrapped.length-1]^=1;
    assert.equal(bounded[mode+'Unwrap'](wrapped,plain),-1);assert(plain.every(x=>x===91));
    assert.throws(()=>bounded[mode+'Wrap'](new Uint8Array(mode==='kw'?53248:53241),new Uint8Array(53256)),/length/);
    assert.throws(()=>bounded[mode+'Unwrap'](new Uint8Array(53256),new Uint8Array(53248)),/length/);
  }
  bounded.destroy();
  const xtsKey=randomBytes(64),xts=lib.createAESXTS(xtsKey,{backend,modules,capacity:33});
  for(const n of [0,1,15,34])assert.throws(()=>xts.encrypt(new Uint8Array(16),new Uint8Array(n),out),/length/);
  assert.throws(()=>xts.decrypt(new Uint8Array(15),new Uint8Array(16),out),/tweak/);
  // Consecutive reads use different tweaks on the same key schedule. A
  // subsequent write still needs the forward data key for ciphertext stealing.
  for (const sector of [1, 2]) {
    const tweak = new Uint8Array(16), plaintext = randomBytes(33);
    tweak[0] = sector;
    const native = createCipheriv('aes-256-xts', xtsKey, tweak);
    const ciphertext = Buffer.concat([native.update(plaintext), native.final()]);
    assert.equal(xts.decrypt(tweak, ciphertext, out), plaintext.length);
    assert.deepEqual(out.subarray(0, plaintext.length), new Uint8Array(plaintext));
    if (sector === 2) {
      assert.equal(xts.encrypt(tweak, plaintext, out), ciphertext.length);
      assert.deepEqual(out.subarray(0, ciphertext.length), new Uint8Array(ciphertext));
    }
  }
  xts.destroy();
}
assert.throws(()=>lib.createAESXTS(new Uint8Array(32)),/differ/);
assert.throws(()=>lib.createAESXTS(new Uint8Array(48)),/key/);
assert.throws(()=>lib.createAESXTS(randomBytes(64),{capacity:16777217}),/capacity/);
assert.throws(()=>lib.createAESXTS(randomBytes(64),{backend:'wasm',modules:{...modules,inverseSimd:new Uint8Array(4097)}}),/size/);
assert.throws(()=>lib.createAESXTS(randomBytes(64),{backend:'wasm',modules:{...modules,forwardSimd:new Uint8Array(4097)}}),/size/);
const invalidXTS=lib.createAESXTS(randomBytes(64),{backend:'wasm',modules:{...modules,inverseSimd:new Uint8Array([0]),forwardSimd:new Uint8Array([0])}});
assert.equal(invalidXTS.simd,false);invalidXTS.destroy();
console.log(`AES-KW/KWP/CCM/XTS: ${checks} Node/RFC API checks; ${subtleChecks} SubtleCrypto KW checks; boundary and failure checks passed`);
