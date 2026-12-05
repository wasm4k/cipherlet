'use strict';

/**
 * Handwritten JavaScript backend for Salsa20; allocates fixed context memory only at setup.
 * Pass this backend to the matching cipher factory. It performs no Wasm loading or compilation.
 * @type {import('./salsa20').Salsa20Backend}
 */
exports.salsaJS = function () {
  var buffer = new ArrayBuffer(65536);
  return { buffer: buffer, core: jsCore(buffer), backend: 'js', simd: false };
};

// Handwritten ES5 Salsa20/20. Round words stay in locals, with direct XOR output.
function jsCore(buffer) {
  var w = new Uint32Array(buffer), auth = require('./poly1305-js.js')(buffer);
  function stream(p,n,low,high) {
    var k0=w[0]|0,k1=w[1]|0,k2=w[2]|0,k3=w[3]|0,k4=w[4]|0,k5=w[5]|0,k6=w[6]|0,k7=w[7]|0;
    var n0=w[8]|0,n1=w[9]|0,x0,x1,x2,x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,t,i;
    while (n>0) {
      x0=0x61707865;x1=k0;x2=k1;x3=k2;x4=k3;x5=0x3320646e;x6=n0;x7=n1;
      x8=low|0;x9=high|0;x10=0x79622d32;x11=k4;x12=k5;x13=k6;x14=k7;x15=0x6b206574;
      // Two double rounds per iteration reduce loop and register-move overhead.
      for (i=0;i<10;i+=2) {
        t=(x0+x12)|0;x4^=(t<<7)|(t>>>25);t=(x4+x0)|0;x8^=(t<<9)|(t>>>23);
        t=(x8+x4)|0;x12^=(t<<13)|(t>>>19);t=(x12+x8)|0;x0^=(t<<18)|(t>>>14);
        t=(x5+x1)|0;x9^=(t<<7)|(t>>>25);t=(x9+x5)|0;x13^=(t<<9)|(t>>>23);
        t=(x13+x9)|0;x1^=(t<<13)|(t>>>19);t=(x1+x13)|0;x5^=(t<<18)|(t>>>14);
        t=(x10+x6)|0;x14^=(t<<7)|(t>>>25);t=(x14+x10)|0;x2^=(t<<9)|(t>>>23);
        t=(x2+x14)|0;x6^=(t<<13)|(t>>>19);t=(x6+x2)|0;x10^=(t<<18)|(t>>>14);
        t=(x15+x11)|0;x3^=(t<<7)|(t>>>25);t=(x3+x15)|0;x7^=(t<<9)|(t>>>23);
        t=(x7+x3)|0;x11^=(t<<13)|(t>>>19);t=(x11+x7)|0;x15^=(t<<18)|(t>>>14);
        t=(x0+x3)|0;x1^=(t<<7)|(t>>>25);t=(x1+x0)|0;x2^=(t<<9)|(t>>>23);
        t=(x2+x1)|0;x3^=(t<<13)|(t>>>19);t=(x3+x2)|0;x0^=(t<<18)|(t>>>14);
        t=(x5+x4)|0;x6^=(t<<7)|(t>>>25);t=(x6+x5)|0;x7^=(t<<9)|(t>>>23);
        t=(x7+x6)|0;x4^=(t<<13)|(t>>>19);t=(x4+x7)|0;x5^=(t<<18)|(t>>>14);
        t=(x10+x9)|0;x11^=(t<<7)|(t>>>25);t=(x11+x10)|0;x8^=(t<<9)|(t>>>23);
        t=(x8+x11)|0;x9^=(t<<13)|(t>>>19);t=(x9+x8)|0;x10^=(t<<18)|(t>>>14);
        t=(x15+x14)|0;x12^=(t<<7)|(t>>>25);t=(x12+x15)|0;x13^=(t<<9)|(t>>>23);
        t=(x13+x12)|0;x14^=(t<<13)|(t>>>19);t=(x14+x13)|0;x15^=(t<<18)|(t>>>14);
        t=(x0+x12)|0;x4^=(t<<7)|(t>>>25);t=(x4+x0)|0;x8^=(t<<9)|(t>>>23);
        t=(x8+x4)|0;x12^=(t<<13)|(t>>>19);t=(x12+x8)|0;x0^=(t<<18)|(t>>>14);
        t=(x5+x1)|0;x9^=(t<<7)|(t>>>25);t=(x9+x5)|0;x13^=(t<<9)|(t>>>23);
        t=(x13+x9)|0;x1^=(t<<13)|(t>>>19);t=(x1+x13)|0;x5^=(t<<18)|(t>>>14);
        t=(x10+x6)|0;x14^=(t<<7)|(t>>>25);t=(x14+x10)|0;x2^=(t<<9)|(t>>>23);
        t=(x2+x14)|0;x6^=(t<<13)|(t>>>19);t=(x6+x2)|0;x10^=(t<<18)|(t>>>14);
        t=(x15+x11)|0;x3^=(t<<7)|(t>>>25);t=(x3+x15)|0;x7^=(t<<9)|(t>>>23);
        t=(x7+x3)|0;x11^=(t<<13)|(t>>>19);t=(x11+x7)|0;x15^=(t<<18)|(t>>>14);
        t=(x0+x3)|0;x1^=(t<<7)|(t>>>25);t=(x1+x0)|0;x2^=(t<<9)|(t>>>23);
        t=(x2+x1)|0;x3^=(t<<13)|(t>>>19);t=(x3+x2)|0;x0^=(t<<18)|(t>>>14);
        t=(x5+x4)|0;x6^=(t<<7)|(t>>>25);t=(x6+x5)|0;x7^=(t<<9)|(t>>>23);
        t=(x7+x6)|0;x4^=(t<<13)|(t>>>19);t=(x4+x7)|0;x5^=(t<<18)|(t>>>14);
        t=(x10+x9)|0;x11^=(t<<7)|(t>>>25);t=(x11+x10)|0;x8^=(t<<9)|(t>>>23);
        t=(x8+x11)|0;x9^=(t<<13)|(t>>>19);t=(x9+x8)|0;x10^=(t<<18)|(t>>>14);
        t=(x15+x14)|0;x12^=(t<<7)|(t>>>25);t=(x12+x15)|0;x13^=(t<<9)|(t>>>23);
        t=(x13+x12)|0;x14^=(t<<13)|(t>>>19);t=(x14+x13)|0;x15^=(t<<18)|(t>>>14);
      }
      w[p>>>2]^=(x0+0x61707865)|0;w[(p+4)>>>2]^=(x1+k0)|0;
      w[(p+8)>>>2]^=(x2+k1)|0;w[(p+12)>>>2]^=(x3+k2)|0;
      w[(p+16)>>>2]^=(x4+k3)|0;w[(p+20)>>>2]^=(x5+0x3320646e)|0;
      w[(p+24)>>>2]^=(x6+n0)|0;w[(p+28)>>>2]^=(x7+n1)|0;
      w[(p+32)>>>2]^=(x8+low)|0;w[(p+36)>>>2]^=(x9+high)|0;
      w[(p+40)>>>2]^=(x10+0x79622d32)|0;w[(p+44)>>>2]^=(x11+k4)|0;
      w[(p+48)>>>2]^=(x12+k5)|0;w[(p+52)>>>2]^=(x13+k6)|0;
      w[(p+56)>>>2]^=(x14+k7)|0;w[(p+60)>>>2]^=(x15+0x6b206574)|0;
      p+=64;n-=64;low=(low+1)>>>0;if (!low) high=(high+1)>>>0;
    }
  }
  return { r:stream, k:auth.k, u:auth.u, f:auth.f };
}
