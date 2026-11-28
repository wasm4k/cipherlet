'use strict';

// Handwritten ES5. State matches chacha.c, except Poly1305 uses ten 13-bit
// limbs so all products and sums are exact JavaScript integers (no BigInt).
module.exports = function (buffer) {
  var b = new Uint8Array(buffer), w = new Uint32Array(buffer);
  function stream(p, n, counter) {
    var k0=w[0]|0, k1=w[1]|0, k2=w[2]|0, k3=w[3]|0;
    var k4=w[4]|0, k5=w[5]|0, k6=w[6]|0, k7=w[7]|0;
    var n0=w[8]|0, n1=w[9]|0, n2=w[10]|0;
    var x0,x1,x2,x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,i;
    while (n > 0) {
      x0=0x61707865; x1=0x3320646e; x2=0x79622d32; x3=0x6b206574;
      x4=k0; x5=k1; x6=k2; x7=k3; x8=k4; x9=k5; x10=k6; x11=k7;
      x12=counter|0; x13=n0; x14=n1; x15=n2;
      for (i=0; i<10; i++) {
        x0=(x0+x4)|0; x12^=x0; x12=(x12<<16)|(x12>>>16);
        x8=(x8+x12)|0; x4^=x8; x4=(x4<<12)|(x4>>>20);
        x0=(x0+x4)|0; x12^=x0; x12=(x12<<8)|(x12>>>24);
        x8=(x8+x12)|0; x4^=x8; x4=(x4<<7)|(x4>>>25);
        x1=(x1+x5)|0; x13^=x1; x13=(x13<<16)|(x13>>>16);
        x9=(x9+x13)|0; x5^=x9; x5=(x5<<12)|(x5>>>20);
        x1=(x1+x5)|0; x13^=x1; x13=(x13<<8)|(x13>>>24);
        x9=(x9+x13)|0; x5^=x9; x5=(x5<<7)|(x5>>>25);
        x2=(x2+x6)|0; x14^=x2; x14=(x14<<16)|(x14>>>16);
        x10=(x10+x14)|0; x6^=x10; x6=(x6<<12)|(x6>>>20);
        x2=(x2+x6)|0; x14^=x2; x14=(x14<<8)|(x14>>>24);
        x10=(x10+x14)|0; x6^=x10; x6=(x6<<7)|(x6>>>25);
        x3=(x3+x7)|0; x15^=x3; x15=(x15<<16)|(x15>>>16);
        x11=(x11+x15)|0; x7^=x11; x7=(x7<<12)|(x7>>>20);
        x3=(x3+x7)|0; x15^=x3; x15=(x15<<8)|(x15>>>24);
        x11=(x11+x15)|0; x7^=x11; x7=(x7<<7)|(x7>>>25);
        x0=(x0+x5)|0; x15^=x0; x15=(x15<<16)|(x15>>>16);
        x10=(x10+x15)|0; x5^=x10; x5=(x5<<12)|(x5>>>20);
        x0=(x0+x5)|0; x15^=x0; x15=(x15<<8)|(x15>>>24);
        x10=(x10+x15)|0; x5^=x10; x5=(x5<<7)|(x5>>>25);
        x1=(x1+x6)|0; x12^=x1; x12=(x12<<16)|(x12>>>16);
        x11=(x11+x12)|0; x6^=x11; x6=(x6<<12)|(x6>>>20);
        x1=(x1+x6)|0; x12^=x1; x12=(x12<<8)|(x12>>>24);
        x11=(x11+x12)|0; x6^=x11; x6=(x6<<7)|(x6>>>25);
        x2=(x2+x7)|0; x13^=x2; x13=(x13<<16)|(x13>>>16);
        x8=(x8+x13)|0; x7^=x8; x7=(x7<<12)|(x7>>>20);
        x2=(x2+x7)|0; x13^=x2; x13=(x13<<8)|(x13>>>24);
        x8=(x8+x13)|0; x7^=x8; x7=(x7<<7)|(x7>>>25);
        x3=(x3+x4)|0; x14^=x3; x14=(x14<<16)|(x14>>>16);
        x9=(x9+x14)|0; x4^=x9; x4=(x4<<12)|(x4>>>20);
        x3=(x3+x4)|0; x14^=x3; x14=(x14<<8)|(x14>>>24);
        x9=(x9+x14)|0; x4^=x9; x4=(x4<<7)|(x4>>>25);
      }
      w[(p+0)>>>2] ^= (x0+0x61707865)|0;
      w[(p+4)>>>2] ^= (x1+0x3320646e)|0;
      w[(p+8)>>>2] ^= (x2+0x79622d32)|0;
      w[(p+12)>>>2] ^= (x3+0x6b206574)|0;
      w[(p+16)>>>2] ^= (x4+k0)|0;
      w[(p+20)>>>2] ^= (x5+k1)|0;
      w[(p+24)>>>2] ^= (x6+k2)|0;
      w[(p+28)>>>2] ^= (x7+k3)|0;
      w[(p+32)>>>2] ^= (x8+k4)|0;
      w[(p+36)>>>2] ^= (x9+k5)|0;
      w[(p+40)>>>2] ^= (x10+k6)|0;
      w[(p+44)>>>2] ^= (x11+k7)|0;
      w[(p+48)>>>2] ^= (x12+counter)|0;
      w[(p+52)>>>2] ^= (x13+n0)|0;
      w[(p+56)>>>2] ^= (x14+n1)|0;
      w[(p+60)>>>2] ^= (x15+n2)|0;
      p+=64; n-=64; counter=(counter+1)|0;
    }
  }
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
  function update(p,n) {
    var r0=w[24],r1=w[25],r2=w[26],r3=w[27],r4=w[28];
    var r5=w[29],r6=w[30],r7=w[31],r8=w[32],r9=w[33];
    var s1=r1*5,s2=r2*5,s3=r3*5,s4=r4*5,s5=r5*5,s6=r6*5,s7=r7*5,s8=r8*5,s9=r9*5;
    var h0=w[34],h1=w[35],h2=w[36],h3=w[37],h4=w[38];
    var h5=w[39],h6=w[40],h7=w[41],h8=w[42],h9=w[43];
    var t0,t1,t2,t3,d0,d1,d2,d3,d4,d5,d6,d7,d8,d9,end=p+n;
    for (; p<end; p+=16) {
      t0=w[p>>>2]; t1=w[(p+4)>>>2]; t2=w[(p+8)>>>2]; t3=w[(p+12)>>>2];
      h0+=t0&8191; h1+=(t0>>>13)&8191; h2+=((t0>>>26)|(t1<<6))&8191;
      h3+=(t1>>>7)&8191; h4+=((t1>>>20)|(t2<<12))&8191;
      h5+=(t2>>>1)&8191; h6+=(t2>>>14)&8191; h7+=((t2>>>27)|(t3<<5))&8191;
      h8+=(t3>>>8)&8191; h9+=(t3>>>21)|2048;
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
  return { r:stream, k:key, u:update, f:finish };
};
