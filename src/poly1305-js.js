'use strict';

// Handwritten exact 13-bit arithmetic shared by ChaCha and secretbox.
module.exports = function (buffer) {
  var w = new Uint32Array(buffer);
  // Every product is below 2^30. imul removes speculative overflow checks;
  // the ordinary multiplication fallback is exact on ES5-only engines.
  var mul = Math.imul || function (a, b) { return (a * b) | 0; };
  function key() {
    // Extract clamped limbs from four words instead of overlapping byte loads.
    var i,t0=w[16]&0x0fffffff,t1=w[17]&0x0ffffffc,t2=w[18]&0x0ffffffc,t3=w[19]&0x0ffffffc;
    w[16]=t0;w[17]=t1;w[18]=t2;w[19]=t3;
    w[24]=t0&8191;w[25]=(t0>>>13)&8191;w[26]=((t0>>>26)|(t1<<6))&8191;
    w[27]=(t1>>>7)&8191;w[28]=((t1>>>20)|(t2<<12))&8191;
    w[29]=(t2>>>1)&8191;w[30]=(t2>>>14)&8191;w[31]=((t2>>>27)|(t3<<5))&8191;
    w[32]=(t3>>>8)&8191;w[33]=t3>>>21;
    for(i=34;i<44;i++)w[i]=0;
  }
  function update(p,n,partial) {
    var r0=w[24]|0,r1=w[25]|0,r2=w[26]|0,r3=w[27]|0,r4=w[28]|0;
    var r5=w[29]|0,r6=w[30]|0,r7=w[31]|0,r8=w[32]|0,r9=w[33]|0;
    var s1=(r1*5)|0,s2=(r2*5)|0,s3=(r3*5)|0,s4=(r4*5)|0,s5=(r5*5)|0,s6=(r6*5)|0,s7=(r7*5)|0,s8=(r8*5)|0,s9=(r9*5)|0;
    var h0=w[34]|0,h1=w[35]|0,h2=w[36]|0,h3=w[37]|0,h4=w[38]|0;
    var h5=w[39]|0,h6=w[40]|0,h7=w[41]|0,h8=w[42]|0,h9=w[43]|0;
    var t0,t1,t2,t3,d0,d1,d2,d3,d4,d5,d6,d7,d8,d9,end=p+n,hibit=partial?0:2048,carry,c1;
    for (; p<end; p+=16) {
      t0=w[p>>>2]; t1=w[(p+4)>>>2]; t2=w[(p+8)>>>2]; t3=w[(p+12)>>>2];
      h0=(h0+(t0&8191))|0; h1=(h1+((t0>>>13)&8191))|0; h2=(h2+(((t0>>>26)|(t1<<6))&8191))|0;
      h3=(h3+((t1>>>7)&8191))|0; h4=(h4+(((t1>>>20)|(t2<<12))&8191))|0;
      h5=(h5+((t2>>>1)&8191))|0; h6=(h6+((t2>>>14)&8191))|0; h7=(h7+(((t2>>>27)|(t3<<5))&8191))|0;
      h8=(h8+((t3>>>8)&8191))|0; h9=(h9+((t3>>>21)|hibit))|0;
      // Two five-product passes, following BearSSL's ctmul32 schedule.
      // Each pass carries across all ten limbs; combine its final carry with
      // the other pass before folding 2^130 back to 5. Keep the passes separate:
      // products stay below 2^30 and sums below 2^32. Unsigned shifts recover
      // carry even when a sum crosses 2^31. See NOTICE for attribution.
      carry=0;
      d0=(carry+mul(h0,r0)+mul(h1,s9)+mul(h2,s8)+mul(h3,s7)+mul(h4,s6))|0; carry=d0>>>13; d0&=8191;
      d1=(carry+mul(h0,r1)+mul(h1,r0)+mul(h2,s9)+mul(h3,s8)+mul(h4,s7))|0; carry=d1>>>13; d1&=8191;
      d2=(carry+mul(h0,r2)+mul(h1,r1)+mul(h2,r0)+mul(h3,s9)+mul(h4,s8))|0; carry=d2>>>13; d2&=8191;
      d3=(carry+mul(h0,r3)+mul(h1,r2)+mul(h2,r1)+mul(h3,r0)+mul(h4,s9))|0; carry=d3>>>13; d3&=8191;
      d4=(carry+mul(h0,r4)+mul(h1,r3)+mul(h2,r2)+mul(h3,r1)+mul(h4,r0))|0; carry=d4>>>13; d4&=8191;
      d5=(carry+mul(h0,r5)+mul(h1,r4)+mul(h2,r3)+mul(h3,r2)+mul(h4,r1))|0; carry=d5>>>13; d5&=8191;
      d6=(carry+mul(h0,r6)+mul(h1,r5)+mul(h2,r4)+mul(h3,r3)+mul(h4,r2))|0; carry=d6>>>13; d6&=8191;
      d7=(carry+mul(h0,r7)+mul(h1,r6)+mul(h2,r5)+mul(h3,r4)+mul(h4,r3))|0; carry=d7>>>13; d7&=8191;
      d8=(carry+mul(h0,r8)+mul(h1,r7)+mul(h2,r6)+mul(h3,r5)+mul(h4,r4))|0; carry=d8>>>13; d8&=8191;
      d9=(carry+mul(h0,r9)+mul(h1,r8)+mul(h2,r7)+mul(h3,r6)+mul(h4,r5))|0; carry=d9>>>13; d9&=8191;
      c1=carry;
      carry=0;
      d0=(carry+d0+mul(h5,s5)+mul(h6,s4)+mul(h7,s3)+mul(h8,s2)+mul(h9,s1))|0; carry=d0>>>13; d0&=8191;
      d1=(carry+d1+mul(h5,s6)+mul(h6,s5)+mul(h7,s4)+mul(h8,s3)+mul(h9,s2))|0; carry=d1>>>13; d1&=8191;
      d2=(carry+d2+mul(h5,s7)+mul(h6,s6)+mul(h7,s5)+mul(h8,s4)+mul(h9,s3))|0; carry=d2>>>13; d2&=8191;
      d3=(carry+d3+mul(h5,s8)+mul(h6,s7)+mul(h7,s6)+mul(h8,s5)+mul(h9,s4))|0; carry=d3>>>13; d3&=8191;
      d4=(carry+d4+mul(h5,s9)+mul(h6,s8)+mul(h7,s7)+mul(h8,s6)+mul(h9,s5))|0; carry=d4>>>13; d4&=8191;
      d5=(carry+d5+mul(h5,r0)+mul(h6,s9)+mul(h7,s8)+mul(h8,s7)+mul(h9,s6))|0; carry=d5>>>13; d5&=8191;
      d6=(carry+d6+mul(h5,r1)+mul(h6,r0)+mul(h7,s9)+mul(h8,s8)+mul(h9,s7))|0; carry=d6>>>13; d6&=8191;
      d7=(carry+d7+mul(h5,r2)+mul(h6,r1)+mul(h7,r0)+mul(h8,s9)+mul(h9,s8))|0; carry=d7>>>13; d7&=8191;
      d8=(carry+d8+mul(h5,r3)+mul(h6,r2)+mul(h7,r1)+mul(h8,r0)+mul(h9,s9))|0; carry=d8>>>13; d8&=8191;
      d9=(carry+d9+mul(h5,r4)+mul(h6,r3)+mul(h7,r2)+mul(h8,r1)+mul(h9,r0))|0; carry=d9>>>13; d9&=8191;
      carry=(carry+c1)|0;
      h0=(d0+carry*5)|0; h1=(d1+(h0>>>13))|0; h0&=8191;
      h2=d2; h3=d3; h4=d4; h5=d5; h6=d6; h7=d7; h8=d8; h9=d9;
    }
    w[34]=h0; w[35]=h1; w[36]=h2; w[37]=h3; w[38]=h4;
    w[39]=h5; w[40]=h6; w[41]=h7; w[42]=h8; w[43]=h9;
  }
  function finish() {
    var i,c=0,g,mask;
    // Fully carry, then select h or h-p without a secret-dependent branch.
    for (i=0; i<10; i++) { c+=w[34+i]; w[34+i]=c&8191; c=Math.floor(c/8192); }
    c*=5;
    for (i=0; i<10; i++) { c+=w[34+i]; w[34+i]=c&8191; c=c>>>13; }
    c=5;
    for (i=0; i<10; i++) { c+=w[34+i]; c=c>>>13; }
    mask=-c; c=5;
    for (i=0; i<10; i++) {
      g=w[34+i]+c; c=g>>>13; w[34+i]=(w[34+i]&~mask)|(g&8191&mask);
    }
    // Four exact 33-bit sums; word stores retain the low 32 bits.
    c=((w[34]|(w[35]<<13)|(w[36]<<26))>>>0)+w[20]; w[44]=c; g=Math.floor(c/4294967296);
    c=((w[36]>>>6)|(w[37]<<7)|(w[38]<<20))>>>0;
    c+=w[21]+g; w[45]=c;
    g=Math.floor(c/4294967296);
    c=(((w[38]>>>12)|(w[39]<<1)|(w[40]<<14)|(w[41]<<27))>>>0)+w[22]+g; w[46]=c;
    g=Math.floor(c/4294967296);
    w[47]=(((w[41]>>>5)|(w[42]<<8)|(w[43]<<21))>>>0)+w[23]+g;
  }
  return { k:key, u:update, f:finish };
};
