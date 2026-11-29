#ifndef CRYPTO4K_CHACHA_LAYOUT_H
#define CRYPTO4K_CHACHA_LAYOUT_H
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
#define EXPORT(n) __attribute__((export_name(n)))
#define KEY ((const u32 *)0)
#define NONCE ((const u32 *)32)
#define PK ((u32 *)64)
#define R ((u32 *)96)
#define H ((u32 *)136)
#define TAG ((u32 *)176)
// Bytes 192..207 hold AEAD lengths; 224..255 retain the XChaCha/XSalsa master key.
// One fixed 64 KiB page: ChaCha payload starts at 256. Salsa reserves
// 256..287 for secretbox key scratch and starts its payload at 288.
// The wrappers reuse block-aligned windows; payload calls preserve state above.
// Scalar and SIMD modules share this layout and use no C stack.
#endif
