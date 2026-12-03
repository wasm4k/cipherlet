// XTS reuses the audited forward Boolean AES rounds and key bitplanes.
// Build XTS whitening with its rounds so CTR/GCM retain their specialized loop.
#define CRYPTO4K_AES_ECB 1
#include "ctr-simd.c"
