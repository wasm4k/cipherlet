// XTS reuses the audited forward Boolean AES rounds and key bitplanes.
// Build ECB separately so CTR/GCM retain their counter-specialized loop.
#define CRYPTO4K_AES_ECB 1
#include "ctr-simd.c"
