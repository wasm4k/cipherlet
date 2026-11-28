'use strict';

// Handwritten exact 13-bit arithmetic shared by ChaCha and secretbox.
module.exports = function (buffer) {
  var b = new Uint8Array(buffer), w = new Uint32Array(buffer);
  function key() {
    var i, bit, at;
    w[16]&=0x0fffffff; w[17]&=0x0ffffffc; w[18]&=0x0ffffffc; w[19]&=0x0ffffffc;
    for (i=0; i<10; i++) {
      bit=i*13; at=64+(bit>>>3);
      w[24+i]=((b[at]|(b[at+1]<<8)|(b[at+2]<<16))>>>(bit&7))&8191;
      w[34+i]=0;
    }
    w[33]&=127;
  }
  function update(p,n,partial) {
    var r0=w[24],r1=w[25],r2=w[26],r3=w[27],r4=w[28];
    var r5=w[29],r6=w[30],r7=w[31],r8=w[32],r9=w[33];
    var s1=r1*5,s2=r2*5,s3=r3*5,s4=r4*5,s5=r5*5,s6=r6*5,s7=r7*5,s8=r8*5,s9=r9*5;
    var h0=w[34],h1=w[35],h2=w[36],h3=w[37],h4=w[38];
    var h5=w[39],h6=w[40],h7=w[41],h8=w[42],h9=w[43];
    var t0,t1,t2,t3,d0,d1,d2,d3,d4,d5,d6,d7,d8,d9,end=p+n,hibit=partial?0:2048;
    for (; p<end; p+=16) {
      t0=w[p>>>2]; t1=w[(p+4)>>>2]; t2=w[(p+8)>>>2]; t3=w[(p+12)>>>2];
      h0+=t0&8191; h1+=(t0>>>13)&8191; h2+=((t0>>>26)|(t1<<6))&8191;
      h3+=(t1>>>7)&8191; h4+=((t1>>>20)|(t2<<12))&8191;
      h5+=(t2>>>1)&8191; h6+=(t2>>>14)&8191; h7+=((t2>>>27)|(t3<<5))&8191;
      h8+=(t3>>>8)&8191; h9+=(t3>>>21)|hibit;
      // Ten products sum below 2^34, well within the exact 53-bit range.
      d0=h0*r0+h1*s9+h2*s8+h3*s7+h4*s6+h5*s5+h6*s4+h7*s3+h8*s2+h9*s1;
      d1=h0*r1+h1*r0+h2*s9+h3*s8+h4*s7+h5*s6+h6*s5+h7*s4+h8*s3+h9*s2;
      d2=h0*r2+h1*r1+h2*r0+h3*s9+h4*s8+h5*s7+h6*s6+h7*s5+h8*s4+h9*s3;
      d3=h0*r3+h1*r2+h2*r1+h3*r0+h4*s9+h5*s8+h6*s7+h7*s6+h8*s5+h9*s4;
      d4=h0*r4+h1*r3+h2*r2+h3*r1+h4*r0+h5*s9+h6*s8+h7*s7+h8*s6+h9*s5;
      d5=h0*r5+h1*r4+h2*r3+h3*r2+h4*r1+h5*r0+h6*s9+h7*s8+h8*s7+h9*s6;
      d6=h0*r6+h1*r5+h2*r4+h3*r3+h4*r2+h5*r1+h6*r0+h7*s9+h8*s8+h9*s7;
      d7=h0*r7+h1*r6+h2*r5+h3*r4+h4*r3+h5*r2+h6*r1+h7*r0+h8*s9+h9*s8;
      d8=h0*r8+h1*r7+h2*r6+h3*r5+h4*r4+h5*r3+h6*r2+h7*r1+h8*r0+h9*s9;
      d9=h0*r9+h1*r8+h2*r7+h3*r6+h4*r5+h5*r4+h6*r3+h7*r2+h8*r1+h9*r0;
      // Each carry is positive and below 2^21, so truncation is exact.
      h0=d0&8191; d1+=((d0/8192)|0); h1=d1&8191; d2+=((d1/8192)|0);
      h2=d2&8191; d3+=((d2/8192)|0); h3=d3&8191; d4+=((d3/8192)|0);
      h4=d4&8191; d5+=((d4/8192)|0); h5=d5&8191; d6+=((d5/8192)|0);
      h6=d6&8191; d7+=((d6/8192)|0); h7=d7&8191; d8+=((d7/8192)|0);
      h8=d8&8191; d9+=((d8/8192)|0); h9=d9&8191;
      h0+=((d9/8192)|0)*5; h1+=h0>>>13; h0&=8191;
    }
    w[34]=h0; w[35]=h1; w[36]=h2; w[37]=h3; w[38]=h4;
    w[39]=h5; w[40]=h6; w[41]=h7; w[42]=h8; w[43]=h9;
  }
  function finish() {
    var i,c=0,g,mask,bit,limb,shift,value;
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
    // Repack one byte at a time and add s with carries; only 16 iterations.
    c=0;
    for (i=0; i<16; i++) {
      bit=i*8; limb=Math.floor(bit/13); shift=bit%13;
      value=(w[34+limb]>>>shift)|(w[35+limb]<<(13-shift));
      c+=(value&255)+b[80+i]; b[176+i]=c&255; c=c>>>8;
    }
  }
  return { k:key, u:update, f:finish };
};
