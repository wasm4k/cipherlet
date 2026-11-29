// Shared arithmetic; POLY_PARTIAL accepts a caller-padded final short block.
// Five radix-2^26 limbs; products and carries fit in unsigned 64-bit locals.
EXPORT("k") void auth_key(void) {
  u32 a=PK[0]&0x0fffffff, b=PK[1]&0x0ffffffc;
  u32 c=PK[2]&0x0ffffffc, d=PK[3]&0x0ffffffc;
  R[0]=a&0x3ffffff; R[1]=((a>>26)|(b<<6))&0x3ffffff;
  R[2]=((b>>20)|(c<<12))&0x3ffffff; R[3]=((c>>14)|(d<<18))&0x3ffffff; R[4]=d>>8;
  H[0]=H[1]=H[2]=H[3]=H[4]=0;
}

// The caller zero-pads AEAD components to complete 16-byte blocks.
EXPORT("u") void auth_update(u32 p, u32 n) {
  u64 r0=R[0], r1=R[1], r2=R[2], r3=R[3], r4=R[4];
  u64 s1=r1*5, s2=r2*5, s3=r3*5, s4=r4*5;
  u32 h0=H[0], h1=H[1], h2=H[2], h3=H[3], h4=H[4];
  for (u32 end=p+n; p<end; p+=16) {
    // Two full-width loads avoid stitching adjacent 32-bit words for each limb.
    u64 lo=*(const u64*)p,hi=*(const u64*)(p+8);
    h0+=(u32)lo&0x3ffffff;h1+=(u32)(lo>>26)&0x3ffffff;
    h2+=(u32)((lo>>52)|(hi<<12))&0x3ffffff;
    h3+=(u32)(hi>>14)&0x3ffffff;h4+=(u32)(hi>>40)
#ifdef POLY_PARTIAL
      | (end-p >= 16 ? (1u<<24) : 0);
#else
      | (1u<<24);
#endif
    u64 d0=h0*r0+h1*s4+h2*s3+h3*s2+h4*s1;
    u64 d1=h0*r1+h1*r0+h2*s4+h3*s3+h4*s2;
    u64 d2=h0*r2+h1*r1+h2*r0+h3*s4+h4*s3;
    u64 d3=h0*r3+h1*r2+h2*r1+h3*r0+h4*s4;
    u64 d4=h0*r4+h1*r3+h2*r2+h3*r1+h4*r0;
    h0=(u32)d0&0x3ffffff; d1+=d0>>26; h1=(u32)d1&0x3ffffff;
    d2+=d1>>26; h2=(u32)d2&0x3ffffff; d3+=d2>>26; h3=(u32)d3&0x3ffffff;
    d4+=d3>>26; h4=(u32)d4&0x3ffffff; h0+=(u32)(d4>>26)*5;
    h1+=h0>>26; h0&=0x3ffffff;
  }
  H[0]=h0; H[1]=h1; H[2]=h2; H[3]=h3; H[4]=h4;
}

EXPORT("f") void auth_finish(void) {
  u32 h0=H[0], h1=H[1], h2=H[2], h3=H[3], h4=H[4];
  h2+=h1>>26; h1&=0x3ffffff; h3+=h2>>26; h2&=0x3ffffff;
  h4+=h3>>26; h3&=0x3ffffff; h0+=(h4>>26)*5; h4&=0x3ffffff;
  h1+=h0>>26; h0&=0x3ffffff;
  u32 g0=h0+5, g1=h1+(g0>>26), g2=h2+(g1>>26);
  u32 g3=h3+(g2>>26), g4=h4+(g3>>26)-(1<<26);
  u32 mask=(g4>>31)-1;
  h0=(h0&~mask)|(g0&mask&0x3ffffff); h1=(h1&~mask)|(g1&mask&0x3ffffff);
  h2=(h2&~mask)|(g2&mask&0x3ffffff); h3=(h3&~mask)|(g3&mask&0x3ffffff);
  h4=(h4&~mask)|(g4&mask&0x3ffffff);
  u64 t=(u64)(h0|(h1<<26))+PK[4]; TAG[0]=(u32)t;
  t=(u64)((h1>>6)|(h2<<20))+PK[5]+(t>>32); TAG[1]=(u32)t;
  t=(u64)((h2>>12)|(h3<<14))+PK[6]+(t>>32); TAG[2]=(u32)t;
  t=(u64)((h3>>18)|(h4<<8))+PK[7]+(t>>32); TAG[3]=(u32)t;
}
