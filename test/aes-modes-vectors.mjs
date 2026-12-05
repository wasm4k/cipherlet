import { randomBytes, createCipheriv } from 'node:crypto';
export function aesModeVectors() {
  const vectors=[];
  for(const keyLength of [16,24,32]) {
    const key=randomBytes(keyLength);
    for(const mode of ['kw','kwp']) for(const n of mode==='kw'?[16,24,32,64,256,4096]:[1,7,8,9,15,16,17,20,31,32,33,129,4097]) {
      const input=randomBytes(n),c=createCipheriv('id-aes'+keyLength*8+'-wrap'+(mode==='kwp'?'-pad':''),key,
        mode==='kwp'?Buffer.from('a65959a6','hex'):Buffer.alloc(8,166));
      vectors.push({mode,key:[...key],input:[...input],cipher:[...Buffer.concat([c.update(input),c.final()])]});
    }
    for(const nonceLength of [7,8,9,10,11,12,13]) for(const tagLength of [32,48,64,80,96,112,128]) {
      for(const n of [0,1,15,16,17,31,65,4097]) {
        const nonce=randomBytes(nonceLength),input=randomBytes(n),aad=randomBytes(n%3?17:0);
        const c=createCipheriv('aes-'+keyLength*8+'-ccm',key,nonce,{authTagLength:tagLength/8});
        c.setAAD(aad,{plaintextLength:n});
        vectors.push({mode:'ccm',key:[...key],nonce:[...nonce],tagLength,aad:[...aad],input:[...input],cipher:[...Buffer.concat([c.update(input),c.final(),c.getAuthTag()])]});
      }
    }
    for(const n of [8191,16383,53247,53248,53249,106513]) {
      const nonce=randomBytes(12),input=randomBytes(n),aad=randomBytes(53249),c=createCipheriv('aes-'+keyLength*8+'-ccm',key,nonce,{authTagLength:16});
      c.setAAD(aad,{plaintextLength:n});
      vectors.push({mode:'ccm',key:[...key],nonce:[...nonce],tagLength:128,aad:[...aad],input:[...input],cipher:[...Buffer.concat([c.update(input),c.final(),c.getAuthTag()])]});
    }
    for(const a of [14,15,16,17,65279,65280,65281,65537]) {
      const nonce=randomBytes(12),input=randomBytes(33),aad=randomBytes(a),c=createCipheriv('aes-'+keyLength*8+'-ccm',key,nonce,{authTagLength:16});
      c.setAAD(aad,{plaintextLength:input.length});
      vectors.push({mode:'ccm',key:[...key],nonce:[...nonce],tagLength:128,aad:[...aad],input:[...input],cipher:[...Buffer.concat([c.update(input),c.final(),c.getAuthTag()])]});
    }
  }
  // Exercise SIMD dispatch, its scalar tail, and every ciphertext-stealing tail
  // after a complete SIMD batch, for both XTS key widths.
  for(const keyLength of [32,64]) for(const n of [16,...Array.from({length:31},(_,i)=>i+17),64,127,128,129,255,256,257,
    272,...Array.from({length:15},(_,i)=>273+i),511,512,513,
    4095,4096,4097,4112,...Array.from({length:15},(_,i)=>4113+i),4225,8191,16383,53247,53248,53249,65536,65537,106513]) {
    const key=randomBytes(keyLength),nonce=randomBytes(16),input=randomBytes(n),c=createCipheriv('aes-'+keyLength*4+'-xts',key,nonce);
    vectors.push({mode:'xts',key:[...key],nonce:[...nonce],input:[...input],cipher:[...Buffer.concat([c.update(input),c.final()])]});
  }
  // RFC 3394 section 4.1 and RFC 5649 section 6 published examples.
  for(const [mode,key,input,cipher] of [
    ['kw','000102030405060708090a0b0c0d0e0f','00112233445566778899aabbccddeeff','1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5'],
    ['kwp','5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8','c37b7e6492584340bed12207808941155068f738','138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a'],
    ['kwp','5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8','466f7250617369','afbeb0f07dfbf5419200f2ccb50bb24f']]) {
    vectors.push({mode,key:[...Buffer.from(key,'hex')],input:[...Buffer.from(input,'hex')],cipher:[...Buffer.from(cipher,'hex')]});
  }
  // RFC 3610 packet vector #1: the first eight bytes are AAD, not plaintext.
  vectors.push({mode:'ccm',key:[...Buffer.from('c0c1c2c3c4c5c6c7c8c9cacbcccdcecf','hex')],nonce:[...Buffer.from('00000003020100a0a1a2a3a4a5','hex')],tagLength:64,
    aad:[0,1,2,3,4,5,6,7],input:Array.from({length:23},(_,i)=>i+8),
    cipher:[...Buffer.from('588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0','hex')]});
  return vectors;
}
// Shared Node/browser public-API checks; every expected ciphertext is an external oracle.
export function checkAESModes(lib, modules, vectors, variants) {
  let checks=0;
  const equal=(a,b,label)=>{if(a.length!==b.length||!a.every((x,i)=>x===b[i]))throw new Error(label);checks++;};
  const rejectCCM=call=>{
    try{call();}catch(error){if(error.message!=='CCM authentication failed')throw error;checks++;return;}
    throw new Error('CCM tamper accepted');
  };
  for(const variant of variants || ['js','wasm',...(modules.inverseSimd||modules.forwardSimd||modules.ctrSimd?['scalar']:[]),
    ...(modules.forwardSimd?['forward-only']:[]),...(modules.inverseSimd?['inverse-only']:[])]) for(const v of vectors) {
    if(variant==='scalar'&&v.mode!=='xts'&&v.mode!=='ccm')continue;
    if((variant==='forward-only'||variant==='inverse-only')&&v.mode!=='xts')continue;
    const backend=variant==='js'?'js':'wasm';
    const selected=variant==='scalar'?{aes:modules.aes,inverse:modules.inverse,ctr:modules.ctr}:
      variant==='forward-only'?{aes:modules.aes,inverse:modules.inverse,forwardSimd:modules.forwardSimd}:
      variant==='inverse-only'?{aes:modules.aes,inverse:modules.inverse,inverseSimd:modules.inverseSimd}:modules;
    const key=new Uint8Array(v.key),input=new Uint8Array(v.input),expected=new Uint8Array(v.cipher);
    const nonce=new Uint8Array(v.nonce||[]),aad=new Uint8Array(v.aad||[]);
    const ctx=(v.mode==='xts'?lib.createAESXTS:lib.createAES)(key,{backend,modules:selected,capacity:Math.max(16,input.length),gcm:false});
    const wrap=v.mode==='kw'||v.mode==='kwp',csize=expected.length;
    const encrypt=(a,b)=>wrap?ctx[v.mode+'Wrap'](a,b):v.mode==='xts'?ctx.encrypt(nonce,a,b):ctx.ccmEncrypt(nonce,a,b,aad,v.tagLength);
    const decrypt=(a,b)=>wrap?ctx[v.mode+'Unwrap'](a,b):v.mode==='xts'?ctx.decrypt(nonce,a,b):ctx.ccmDecrypt(nonce,a,b,aad,v.tagLength);
    key.fill(0);
    const out=new Uint8Array(csize+9).fill(91),plain=new Uint8Array(csize+9).fill(91);
    if(encrypt(input,out)!==csize)throw new Error('ciphertext length');
    equal(out.subarray(0,csize),expected,v.mode+' encrypt');equal(out.subarray(csize),new Uint8Array(9).fill(91),'cipher suffix');
    if(decrypt(expected,plain)!==input.length)throw new Error(v.mode+' plaintext length');
    equal(plain.subarray(0,input.length),input,v.mode+' decrypt');equal(plain.subarray(input.length),new Uint8Array(plain.length-input.length).fill(91),'plaintext suffix');
    if(v.mode!=='xts') {
      for(const at of [0,...(expected.length>53248?[53248]:[]),expected.length-1]) {
        expected[at]^=128;plain.fill(91);
        if(v.mode==='ccm') {
          rejectCCM(()=>decrypt(expected,plain));
          equal(plain.subarray(input.length),new Uint8Array(plain.length-input.length).fill(91),'failed CCM output suffix');
        } else {
          if(decrypt(expected,plain)!==-1)throw new Error('tamper accepted');
          equal(plain,new Uint8Array(plain.length).fill(91),'failed authentication output');
        }
        expected[at]^=128;
      }
    }
    if(v.mode==='ccm') {
      rejectCCM(()=>decrypt(expected.subarray(0,v.tagLength/8-1),plain));
      rejectCCM(()=>decrypt(expected.subarray(0,expected.length-1),plain));
      nonce[0]^=1;rejectCCM(()=>decrypt(expected,plain));nonce[0]^=1;
      if(aad.length){aad[0]^=1;rejectCCM(()=>decrypt(expected,plain));aad[0]^=1;}
      else rejectCCM(()=>ctx.ccmDecrypt(nonce,expected,plain,new Uint8Array([1]),v.tagLength));
    }
    for(const shift of [-7,0,9,...(v.mode==='ccm'&&input.length>53248?[-53249,53249]:[])]) {
      const buf=new Uint8Array(csize+Math.abs(shift)+96),start=24+Math.max(0,-shift),end=start+shift;
      const source=buf.subarray(start,start+input.length),target=buf.subarray(end,end+csize);source.set(input);
      encrypt(source,target);equal(target,expected,'encrypt overlap');
      const dest=buf.subarray(start,start+csize);if(decrypt(target,dest)!==input.length)throw new Error('overlap length');
      equal(dest.subarray(0,input.length),input,'decrypt overlap');
      if(v.mode==='ccm') {
        target.set(expected);target[csize-1]^=128;
        rejectCCM(()=>decrypt(target,dest));
        target.set(expected);if(decrypt(target,dest)!==input.length)throw new Error('CCM reuse length');
        equal(dest.subarray(0,input.length),input,'CCM reuse after overlapping failure');
      }
    }
    // Operations after failed authentication and overlapping output must still work.
    encrypt(input,out);equal(out.subarray(0,csize),expected,'reuse');
    if(!wrap) {
      const saved=nonce.slice();
      const aliasBuffer=new Uint8Array(Math.max(nonce.length,csize)),aliasNonce=aliasBuffer.subarray(0,nonce.length);
      aliasNonce.set(nonce);
      if(v.mode==='xts')ctx.encrypt(aliasNonce,input,aliasBuffer);
      else ctx.ccmEncrypt(aliasNonce,input,aliasBuffer,aad,v.tagLength);
      equal(aliasBuffer.subarray(0,csize),expected,'nonce/output overlap');equal(nonce,saved,'unchanged nonce');
      if(v.mode==='ccm') {
        aliasNonce.set(nonce);ctx.ccmDecrypt(aliasNonce,expected,aliasBuffer,aad,v.tagLength);
        equal(aliasBuffer.subarray(0,input.length),input,'CCM decrypt nonce/output overlap');
        const aadBuffer=new Uint8Array(Math.max(aad.length,input.length)),aliasAAD=aadBuffer.subarray(0,aad.length);
        aliasAAD.set(aad);ctx.ccmDecrypt(nonce,expected,aadBuffer,aliasAAD,v.tagLength);
        equal(aadBuffer.subarray(0,input.length),input,'CCM decrypt AAD/output overlap');
      }
    }
    ctx.destroy();ctx.destroy();let rejected=false;try{encrypt(input,out);}catch(e){rejected=true;}if(!rejected)throw new Error('destroy');checks++;
  }
  return checks;
}
