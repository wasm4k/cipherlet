// Independent array-state oracle, separate from the local-variable runtime cores.
import { randomBytes } from 'node:crypto';
export function salsaOracle(key, nonce, input, low = 0, high = 0) {
  const read = (b, p) => (b[p] | b[p+1]<<8 | b[p+2]<<16 | b[p+3]<<24) >>> 0;
  const constants = [0x61707865,0x3320646e,0x79622d32,0x6b206574];
  function permute(s) {
    const x = s.slice();
    function quarter(a,b,c,d) {
      for (const [dest,left,right,shift] of [[b,a,d,7],[c,b,a,9],[d,c,b,13],[a,d,c,18]]) {
        const t = (x[left]+x[right])>>>0;
        x[dest] = (x[dest]^((t<<shift)|(t>>>(32-shift))))>>>0;
      }
    }
    for (let i=0;i<10;i++) {
      for (const q of [[0,4,8,12],[5,9,13,1],[10,14,2,6],[15,3,7,11],
        [0,1,2,3],[5,6,7,4],[10,11,8,9],[15,12,13,14]]) quarter(...q);
    }
    return x;
  }
  function state(k,n,lo,hi) {
    return [constants[0],read(k,0),read(k,4),read(k,8),read(k,12),constants[1],read(n,0),read(n,4),
      lo,hi,constants[2],read(k,16),read(k,20),read(k,24),read(k,28),constants[3]];
  }
  if (nonce.length===24) {
    const x=permute(state(key,nonce,read(nonce,8),read(nonce,12))), derived=new Uint8Array(32);
    for (const [i,j] of [0,5,10,15,6,7,8,9].entries()) for (let z=0;z<4;z++) derived[i*4+z]=x[j]>>>(8*z);
    key=derived;nonce=nonce.subarray(16);
  }
  const out=new Uint8Array(input.length);
  for (let p=0;p<input.length;p+=64) {
    const s=state(key,nonce,low,high),x=permute(s);
    for(let j=0;j<Math.min(64,input.length-p);j++) out[p+j]=input[p+j]^(((x[j>>>2]+s[j>>>2])>>>0)>>>(8*(j&3)));
    low=(low+1)>>>0;if(!low)high=(high+1)>>>0;
  }
  return out;
}
export function secretboxOracle(key,nonce,input) {
  const m=new Uint8Array(input.length+32);m.set(input,32);
  const stream=salsaOracle(key,nonce,m), cipher=stream.subarray(32);
  const little=b=>{let x=0n;for(let i=b.length-1;i>=0;i--)x=(x<<8n)|BigInt(b[i]);return x;};
  const r=little(stream.subarray(0,16))&0x0ffffffc0ffffffc0ffffffc0fffffffn;
  let h=0n;
  for(let i=0;i<cipher.length;i+=16) {
    const block=cipher.subarray(i,i+16);h=((h+little(block)+(1n<<BigInt(8*block.length)))*r)%((1n<<130n)-5n);
  }
  let tag=(h+little(stream.subarray(16,32)))&((1n<<128n)-1n);
  const out=new Uint8Array(input.length+16);out.set(cipher,16);
  for(let i=0;i<16;i++){out[i]=Number(tag&255n);tag>>=8n;}return out;
}
export function salsaVectors() {
  const vectors=[];
  for(const extended of [false,true]) for(const n of [0,1,2,7,15,16,17,31,32,33,47,63,64,65,127,128,129,255,256,257,4095,4096,4097,65023,65024,65025,65183,65184,65185,65200,65215,65216,65217,65247,65248,65249,65536,130399,130400,130401,130431,130432,130433]) {
    const key=randomBytes(32),nonce=randomBytes(extended?24:8),input=randomBytes(n);
    vectors.push({extended,key:[...key],nonce:[...nonce],input:[...input],raw:[...salsaOracle(key,nonce,input)],
      sealed:extended?[...secretboxOracle(key,nonce,input)]:null});
  }
  return vectors;
}
// Self-contained so the exact same public API checks run in Chromium.
export function checkSalsa(lib, modules, vectors, variants) {
  let checks=0;
  function equal(a,b,label) { if(a.length!==b.length||!a.every((v,i)=>v===b[i])) throw new Error(label); checks++; }
  // Repeat boundary vectors in a larger context to exercise bounded output views.
  for(const variant of variants || ['js','scalar',...(modules.salsaSimd?['simd']:[])]) for(const v of vectors)
    for(const capacity of [Math.max(16,v.input.length),...([255,256,257,8191,16383].includes(v.input.length)?[65536]:[])]) {
    const backend=variant==='js'?'js':'wasm';
    const selected=variant==='scalar'?{salsa:modules.salsa}:variant==='simd'?{salsa:modules.salsa,salsaSimd:modules.salsaSimd}:modules;
    const key=new Uint8Array(v.key),nonce=new Uint8Array(v.nonce),input=new Uint8Array(v.input),n=input.length;
    const ctx=lib[v.extended?'createXSalsa20':'createSalsa20'](key,{backend,modules:selected,capacity});
    if(ctx.backend!==backend||ctx.simd!==(variant==='simd'))throw new Error('backend selection');
    key.fill(0); // Setup owns its key.
    const raw=new Uint8Array(n+13).fill(91),expected=new Uint8Array(v.raw);
    if(ctx.xor(nonce,input,raw)!==n)throw new Error('raw length');
    equal(raw.subarray(0,n),expected,'raw');equal(raw.subarray(n),new Uint8Array(13).fill(91),'raw suffix');
    for(const shift of [-9,0,7,...(n>65216?[-65217,65217]:[])]) {
      const buffer=new Uint8Array(n+64+Math.abs(shift)),a=16+Math.max(0,-shift),b=a+shift;
      const source=buffer.subarray(a,a+n),out=buffer.subarray(b,b+n);source.set(input);
      ctx.xor(nonce,source,out);equal(out,expected,'raw overlap');
    }
    if(v.extended) {
      const sealed=new Uint8Array(n+16),plain=new Uint8Array(n+16).fill(91);
      ctx.encrypt(nonce,input,sealed);equal(sealed,new Uint8Array(v.sealed),'secretbox');
      if(ctx.decrypt(nonce,sealed,plain)!==n)throw new Error('plaintext length');
      equal(plain.subarray(0,n),input,'open');equal(plain.subarray(n),new Uint8Array(16).fill(91),'suffix');
      for(const bit of [0,15,sealed.length-1,...(n>65216?[65216]:[])]) {
        sealed[bit]^=128;plain.fill(91);
        if(ctx.decrypt(nonce,sealed,plain)!==-1)throw new Error('tag accepted');
        equal(plain,new Uint8Array(plain.length).fill(91),'failed tag output');
        const alias=new Uint8Array(sealed.length+1);alias.set(sealed);
        const saved=alias.slice();
        if(ctx.decrypt(nonce,alias.subarray(0,sealed.length),alias.subarray(17))!==-1)throw new Error('overlapping tag accepted');
        equal(alias,saved,'failed overlap untouched');sealed[bit]^=128;
      }
      for(const shift of [-16,-15,-11,0,5,...(n>65216?[-65217,65217]:[])]) {
        const buffer=new Uint8Array(n+96+Math.abs(shift)),a=24+Math.max(0,-shift),b=a+shift;
        const source=buffer.subarray(a,a+n),out=buffer.subarray(b,b+n+16);source.set(input);
        ctx.encrypt(nonce,source,out);equal(out,sealed,'seal overlap');
        const dest=buffer.subarray(a,a+n);ctx.decrypt(nonce,out,dest);equal(dest,input,'open overlap');
      }
      // A changed nonce must derive from the original key after failed authentication.
      nonce[0]^=1;ctx.encrypt(nonce,input,sealed);nonce[0]^=1;
      ctx.encrypt(nonce,input,sealed);equal(sealed,new Uint8Array(v.sealed),'reuse');
    }
    ctx.destroy();ctx.destroy();
    let threw=false;try{ctx.xor(nonce,input,raw);}catch(e){threw=true;}if(!threw)throw new Error('destroy');checks++;
  }
  return checks;
}
