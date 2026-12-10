# Performance against reference libraries and native APIs

<!-- performance-inputs: c3954ae0647882c671f1e177f82fc7fd94e455f79eac8e772e6df3961ad2aa0c -->

Cipherlet 0.1.0 runtime `a79e395`. The fresh-key Node AES-GCM comparisons were measured on 2026-12-10 (`6134b29`). The retained-key 4 KiB Node AES-GCM encryption row and browser SubtleCrypto comparisons are from the same day (`b2671e8`). Other rows were measured on 2026-12-09 on the same runtime and Wasm build (libsodium adapter `9e221be`). Each cell gives the median of paired **baseline time / cipherlet time**, followed by its 95% bootstrap interval. At the same input size, 1.20 means 20% higher throughput for cipherlet; 0.80 means 20% lower.

**One retained-key comparison is confirmed:** cipherlet JS had higher throughput than noble for 4 KiB AES-256-GCM encryption in Node. It met the load and spread limits on both December 9 and 10; the table gives the latest ratio in bold. All other retained-key estimates are **inconclusive**. An interval from one run cannot correct for competing host activity.

Cipherlet reuses caller outputs throughout. In the retained-key comparisons it also reuses the expanded key. Noble and awasm use their one-shot APIs: CTR/CBC and raw streams reuse outputs. GCM, KW/KWP and awasm authenticated stream ciphers allocate results; noble authenticated stream ciphers receive caller outputs. The references perform their per-message key setup inside the call. Node/OpenSSL includes per-message setup and output allocation; libsodium reuses outputs through the Node native adapter. Loading and compilation are outside the timed calls.

## Node

Node 22 on Windows x64 for noble-ciphers 2.4.0, awasm-noble 0.1.4 and Node/OpenSSL 3.x. For XChaCha20, Salsa20 and XSalsa20 the native columns use libsodium 1.x under Node 22 on Linux x64. Each pair runs on the same platform. Sizes are plaintext lengths, before padding, wrapping or tags.

| Operation | Size | JS vs noble | Wasm vs awasm | JS vs native | Wasm vs native |
| --- | ---: | ---: | ---: | ---: | ---: |
| AES-CTR XOR | 4 KiB | 1.83 [1.71–2.02] | 3.04 [2.88–3.21] | 0.20 [0.18–0.22] | 0.96 [0.90–1.01] |
| AES-CBC encrypt | 4 KiB | 1.75 [1.62–1.90] | 1.36 [1.12–1.39] | 0.36 [0.31–0.36] | 0.65 [0.64–0.70] |
| AES-CBC decrypt | 4 KiB | 1.93 [1.77–2.03] | 2.24 [2.22–2.62] | 0.23 [0.22–0.26] | 0.88 [0.84–0.95] |
| AES-GCM encrypt | 64 B | 15.24 [13.36–18.17] | 63.89 [48.59–72.68] | 4.27 [4.18–4.44] | 7.53 [7.21–7.94] |
| AES-GCM encrypt | 4 KiB | **3.41 [3.36–3.59]** | 6.30 [6.19–6.36] | 0.21 [0.20–0.24] | 0.77 [0.58–0.91] |
| AES-GCM decrypt | 4 KiB | 3.54 [3.40–4.47] | 6.50 [5.80–7.43] | 0.20 [0.18–0.23] | 0.82 [0.79–0.89] |
| AES-GCM encrypt | 64 KiB | 2.80 [2.43–3.08] | 3.09 [2.86–3.14] | 0.091 [0.084–0.094] | 0.43 [0.39–0.46] |
| AES-CCM encrypt | 4 KiB | Unavailable | Unavailable | 0.21 [0.18–0.30] | 0.59 [0.49–0.62] |
| AES-CCM decrypt | 4 KiB | Unavailable | Unavailable | 0.22 [0.20–0.23] | 0.57 [0.52–0.60] |
| AES-XTS encrypt | 4 KiB | Unavailable | Unavailable | 0.28 [0.24–0.29] | 1.04 [0.98–1.22] |
| AES-XTS decrypt | 4 KiB | Unavailable | Unavailable | 0.27 [0.26–0.31] | 0.80 [0.75–0.85] |
| AES-KW wrap | 32 B | 1.84 [1.65–1.91] | 1.57 [1.45–1.60] | 1.94 [1.66–2.23] | 3.43 [3.29–3.78] |
| AES-KW unwrap | 32 B | 2.45 [2.26–2.82] | 1.54 [1.49–1.69] | 2.30 [2.17–2.38] | 4.12 [3.66–4.81] |
| AES-KWP wrap | 32 B | 1.90 [1.62–1.96] | 1.54 [1.24–1.72] | 2.08 [1.84–2.39] | 3.73 [3.54–4.44] |
| AES-KWP unwrap | 32 B | 2.27 [2.03–2.44] | 1.76 [1.63–1.88] | 2.33 [2.30–2.37] | 3.82 [3.23–4.77] |
| ChaCha20 XOR | 4 KiB | 1.69 [1.45–1.87] | 1.69 [1.54–2.06] | 1.69 [1.31–2.35] | 3.85 [3.73–4.07] |
| ChaCha20-Poly1305 encrypt | 4 KiB | 2.16 [2.09–2.40] | 2.18 [2.06–2.29] | 0.67 [0.65–0.68] | 2.63 [2.49–2.82] |
| ChaCha20-Poly1305 decrypt | 4 KiB | 2.31 [2.03–2.39] | 2.29 [1.94–2.36] | 0.91 [0.74–1.04] | 2.30 [2.25–2.38] |
| XChaCha20 XOR | 4 KiB | 1.57 [1.46–1.68] | 1.73 [1.56–1.85] | 0.22 [0.22–0.23] | 0.63 [0.58–0.67] |
| XChaCha20-Poly1305 encrypt | 4 KiB | 2.24 [2.22–2.34] | 2.54 [2.33–2.84] | 0.21 [0.20–0.21] | 0.66 [0.65–0.67] |
| XChaCha20-Poly1305 decrypt | 4 KiB | 2.34 [2.12–2.58] | 2.23 [2.15–2.32] | 0.211 [0.209–0.212] | 0.656 [0.655–0.661] |
| Salsa20 XOR | 4 KiB | 1.90 [1.77–2.05] | 1.59 [1.49–1.70] | 0.24 [0.24–0.25] | 0.55 [0.54–0.55] |
| XSalsa20 XOR | 4 KiB | 1.77 [1.73–1.81] | 1.61 [1.53–1.71] | 0.252 [0.251–0.255] | 0.57 [0.56–0.57] |
| XSalsa20-Poly1305 (secretbox) encrypt | 4 KiB | 2.42 [1.99–2.58] | 2.44 [2.32–2.71] | 0.24 [0.23–0.25] | 0.64 [0.62–0.66] |
| XSalsa20-Poly1305 (secretbox) decrypt | 4 KiB | 2.09 [1.67–2.21] | 2.52 [2.33–2.74] | 0.249 [0.248–0.249] | 0.68 [0.67–0.68] |

Noble and awasm do not expose matching CCM/XTS APIs. Raw streams and CTR use the same XOR operation in both directions.

### Fresh AES-256-GCM keys

Windows Node, 4 KiB per message. One timed operation starts with raw key bytes, encrypts the whole batch with distinct 12-byte nonces, and includes public cleanup. Cipherlet creates and destroys one context per batch and reuses caller outputs; noble, awasm and Node/OpenSSL set up each message and allocate its ciphertext and tag. Wasm modules are precompiled. The caller keeps all outputs until the batch completes. Both sides check every ciphertext and tag against SubtleCrypto before and after timing.

| Messages per key | JS vs noble | Wasm vs awasm | JS vs Node/OpenSSL | Wasm vs Node/OpenSSL |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 0.84 [0.68–0.99] | 0.38 [0.26–0.45] | 0.056 [0.037–0.062] | 0.070 [0.044–0.090] |
| 2 | 1.33 [1.17–1.66] | 0.71 [0.66–0.75] | — | — |
| 3 | — | 1.03 [0.94–1.12] | — | — |
| 4 | — | 1.27 [0.81–1.36] | — | — |
| 8 | 2.71 [2.14–2.94] | 2.03 [1.83–2.34] | 0.14 [0.14–0.21] | 0.24 [0.23–0.67] |
| 64 | 3.41 [3.20–3.75] | 5.01 [3.81–5.22] | 0.19 [0.15–0.21] | 0.65 [0.39–1.00] |

An em dash means not measured. **All fresh-key estimates are inconclusive:** none of the 34 series met the spread limits. At three messages the Wasm/awasm estimates fell on both sides of parity; there is no established break-even count. The focused runs near parity used 1100 ms of warmup and 180 ms per side.

## Browsers

Windows x64, AES-256 encryption. The 4 KiB library comparisons use the same reference versions as Node; all are **inconclusive**.

| Engine | Operation | JS vs noble | Wasm vs awasm |
| --- | --- | ---: | ---: |
| Chromium 159 | AES-CTR encrypt | 1.14 [1.03–1.31] | 2.83 [2.56–3.07] |
| Chromium 159 | AES-CBC encrypt | 1.15 [1.09–1.28] | 1.06 [1.01–1.18] |
| Chromium 159 | AES-GCM encrypt | 2.90 [2.79–3.48] | 6.58 [5.86–7.15] |
| WebKit 27 | AES-CTR encrypt | 1.39 [1.17–1.62] | 3.02 [2.51–3.54] |
| WebKit 27 | AES-CBC encrypt | 1.40 [1.25–1.55] | 1.81 [1.66–1.97] |
| WebKit 27 | AES-GCM encrypt | 2.89 [2.49–3.22] | 5.10 [4.36–5.84] |

SubtleCrypto reuses an imported AES key. Its time includes the Promise, completion of one encryption and allocation of the ciphertext and tag. Cipherlet retains the key and reuses the caller’s output. The Windows browser process tree was pinned to one logical CPU, with one encryption outstanding at a time. Both sides use a 12-byte IV, 32 bytes of AAD and a 128-bit tag; the browser verifies both outputs against Node’s ciphertext and tag before and after timing.

| Engine | Plaintext | JS vs SubtleCrypto | Wasm vs SubtleCrypto |
| --- | ---: | ---: | ---: |
| Chromium 159 | 64 B | 2.87 [2.67–3.68] | 6.85 [6.06–7.60] |
| Chromium 159 | 4 KiB | 0.13 [0.12–0.15] | 0.77 [0.71–0.87] |
| Chromium 159 | 64 KiB | 0.046 [0.045–0.052] | 0.29 [0.27–0.31] |
| WebKit 27 | 64 B | 65.96 [64.01–67.85] | 154.15 [148.75–160.22] |
| WebKit 27 | 4 KiB | 1.92 [1.86–1.97] | 5.17 [4.99–5.23] |
| WebKit 27 | 64 KiB | 0.58 [0.56–0.61] | 1.50 [1.48–1.57] |

## Measurement conditions

Host CPU: x86-64 CPU. AES uses 256-bit keys (two for XTS); all contexts have 64 KiB message capacity. The Wasm build includes the available SIMD accelerators. AES-GCM at 64 B, CBC encryption and KW/KWP use scalar AES. Bulk CTR/GCM, CBC decryption, XTS and stream ciphers use SIMD for complete batches. CCM combines SIMD counter batches with a scalar CBC-MAC. GCM uses SIMD GHASH at every measured size; Poly1305 uses scalar code.

Each refreshed cell shows its most recent completed series. Both implementations must match the oracle before and after timing. The standard Node series warmed both implementations for 550 ms, then alternated the order of 15 adjacent pairs of at least 65 ms per side. Browsers used 800 ms and 80 ms respectively. A direction qualifies only if repeated with verified CPU placement, at most 25% total activity and 20% on the sibling, ratio IQR at most 10%, each timing IQR at most 15%, and intervals on the same side of 1. A missing measurement is not evidence of equal speed.

Measured Wasm: Clang 19, Binaryen, `simd128`. The module set digest covers the sorted `.wasm` filenames, each followed by a NUL byte and the 32-byte SHA-256 digest of the module.

Wasm module set SHA-256: `b414a3124df954ecdc6f0108bd381ece80652c38543290b4262b8f85c16bc6ca`.
