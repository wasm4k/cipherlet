# Performance against reference libraries and native APIs

<!-- performance-inputs: d8d920f7edc484f98e15eeadac10791a325ec4faca3bbcc2f958b6844ea6e85d -->

Development revision `88c41d9`, measured 2026-12-10 on an x86-64 CPU. Each cell shows the median of paired **reference time / cipherlet time** and its 95% bootstrap interval. At the same message size, 1.20 means 20% higher throughput for cipherlet; 0.80 means 20% lower. **All estimates are inconclusive:** none has two repeats that meet all the load and spread limits.

## Node

### Fresh AES-256-GCM keys

Windows x64, Node 22. One timed operation opens a fresh key, encrypts one 4 KiB message with 32 bytes of AAD and a 12-byte nonce, and performs public cleanup. Wasm compilation and construction of caller-owned slots happen before timing. Cipherlet reuses caller outputs; the references allocate their results. Both sides match SubtleCrypto before and after timing.

| Cipherlet backend | vs noble-ciphers 2.4.0 | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: | ---: |
| JS | 0.81 [0.77–1.09] | — | 0.047 [0.042–0.051] |
| Wasm, prepared modules | — | 0.45 [0.31–0.48] | 0.042 [0.037–0.055] |
| Wasm, caller-owned instances | — | 2.61 [2.54–2.63] | 0.31 [0.27–0.37] |

Each cell shows the latest of at least two independent runs with 15 alternating adjacent pairs. Most used 650 ms warmup and 80 ms per side; the caller-owned comparison with awasm used 1 s and 250 ms. See the [usage example](usage.md#caller-owned-wasm-instances) for slot ownership.

### Retained keys

Node 22, Linux x64, noble-ciphers 2.4.0 and awasm-noble 0.1.4. Native means Node/OpenSSL 3.x for AES and ChaCha20, and libsodium 1.x for XChaCha20, Salsa20 and XSalsa20. Sizes are plaintext lengths. Each series used nine adjacent pairs of at least 40 ms per side after 300 ms warmup per implementation.

| Operation | Size | JS vs noble | Wasm vs awasm | JS vs native | Wasm vs native |
| --- | ---: | ---: | ---: | ---: | ---: |
| AES-CTR XOR | 4 KiB | 1.91 [1.83–1.93] | 3.14 [3.12–3.26] | 0.15 [0.14–0.15] | 0.64 [0.62–0.67] |
| AES-CBC encrypt | 4 KiB | 1.79 [1.78–1.81] | 1.36 [1.28–1.36] | 0.27 [0.27–0.29] | 0.51 [0.50–0.53] |
| AES-CBC decrypt | 4 KiB | 1.82 [1.81–1.86] | 2.28 [2.15–2.29] | 0.16 [0.16–0.18] | 0.50 [0.46–0.54] |
| AES-GCM encrypt | 64 B | 12.28 [11.95–12.69] | 56.90 [56.34–58.80] | 2.87 [2.62–2.93] | 5.66 [5.57–5.96] |
| AES-GCM encrypt | 4 KiB | 3.29 [3.26–3.36] | 6.06 [5.98–6.18] | 0.15 [0.15–0.17] | 0.63 [0.63–0.66] |
| AES-GCM decrypt | 4 KiB | 3.26 [3.12–3.29] | 6.06 [5.98–6.13] | 0.15 [0.14–0.15] | 0.58 [0.57–0.59] |
| AES-GCM encrypt | 64 KiB | 2.60 [2.08–2.72] | 3.09 [2.94–3.29] | 0.15 [0.15–0.16] | 0.67 [0.67–0.68] |
| AES-CCM encrypt | 4 KiB | Unavailable | Unavailable | 0.17 [0.17–0.19] | 0.43 [0.41–0.45] |
| AES-CCM decrypt | 4 KiB | Unavailable | Unavailable | 0.16 [0.16–0.18] | 0.40 [0.39–0.42] |
| AES-XTS encrypt | 4 KiB | Unavailable | Unavailable | 0.19 [0.17–0.19] | 0.82 [0.74–0.86] |
| AES-XTS decrypt | 4 KiB | Unavailable | Unavailable | 0.18 [0.17–0.21] | 0.54 [0.52–0.56] |
| AES-KW wrap | 32 B | 1.69 [1.63–1.78] | 1.60 [1.58–1.62] | 1.64 [1.61–1.65] | 2.83 [2.76–2.95] |
| AES-KW unwrap | 32 B | 2.11 [2.06–2.15] | 1.68 [1.68–1.71] | 1.99 [1.97–2.00] | 3.37 [3.34–3.51] |
| AES-KWP wrap | 32 B | 1.86 [1.83–1.91] | 1.63 [1.45–1.64] | 1.66 [1.63–1.66] | 3.03 [3.00–3.20] |
| AES-KWP unwrap | 32 B | 2.22 [2.14–2.24] | 1.73 [1.70–1.75] | 1.91 [1.88–1.94] | 3.37 [3.30–3.48] |
| ChaCha20 XOR | 4 KiB | 1.66 [1.64–1.68] | 1.67 [1.64–1.71] | 1.02 [0.97–1.07] | 2.71 [2.56–2.73] |
| ChaCha20-Poly1305 encrypt | 4 KiB | 2.01 [1.99–2.06] | 1.83 [1.77–1.86] | 0.57 [0.55–0.60] | 1.74 [1.72–1.90] |
| ChaCha20-Poly1305 decrypt | 4 KiB | 2.01 [2.00–2.03] | 1.85 [1.82–1.87] | 0.52 [0.51–0.53] | 1.62 [1.56–1.64] |
| XChaCha20 XOR | 4 KiB | 1.64 [1.63–1.66] | 1.73 [1.70–1.76] | 0.23 [0.23–0.23] | 0.63 [0.63–0.64] |
| XChaCha20-Poly1305 encrypt | 4 KiB | 2.05 [2.00–2.06] | 1.94 [1.93–1.97] | 0.21 [0.21–0.22] | 0.65 [0.65–0.66] |
| XChaCha20-Poly1305 decrypt | 4 KiB | 2.06 [2.05–2.08] | 1.94 [1.91–1.97] | 0.22 [0.21–0.22] | 0.65 [0.64–0.66] |
| Salsa20 XOR | 4 KiB | 1.70 [1.69–1.74] | 1.53 [1.51–1.54] | 0.24 [0.24–0.25] | 0.56 [0.55–0.57] |
| XSalsa20 XOR | 4 KiB | 1.72 [1.71–1.74] | 0.99 [0.97–0.99] | 0.25 [0.25–0.25] | 0.56 [0.56–0.57] |
| XSalsa20-Poly1305 (secretbox) encrypt | 4 KiB | 1.89 [1.87–1.92] | 1.82 [1.79–1.85] | 0.24 [0.24–0.25] | 0.68 [0.60–0.69] |
| XSalsa20-Poly1305 (secretbox) decrypt | 4 KiB | 2.02 [2.00–2.06] | 1.60 [1.57–1.62] | 0.25 [0.25–0.25] | 0.68 [0.67–0.68] |

Cipherlet retains expanded keys and reuses caller outputs. Noble and awasm use their public one-shot APIs, including per-message setup. Both accept outputs for CTR, CBC and stream XOR. Noble authenticated streams also accept outputs; awasm authenticated streams, GCM and key wrapping allocate results. Node includes per-message setup and output allocation. The libsodium adapter includes argument validation and reuses outputs. Neither reference library exposes a matching CCM or XTS API.

## Browsers

Windows x64, AES-256 encryption. Both browsers used nine alternating pairs of at least 55 ms per side after 400 ms warmup per implementation. These 4 KiB library comparisons use the same reference versions and output policies as Node.

| Engine | Operation | JS vs noble | Wasm vs awasm |
| --- | --- | ---: | ---: |
| Chromium 159 | AES-CTR encrypt | 1.21 [1.18–1.23] | 2.71 [2.66–2.75] |
| Chromium 159 | AES-CBC encrypt | 1.28 [1.26–1.31] | 1.10 [1.08–1.10] |
| Chromium 159 | AES-GCM encrypt | 2.78 [2.21–3.09] | 6.16 [6.15–6.32] |
| WebKit 27 | AES-CTR encrypt | 1.19 [1.17–1.22] | 1.64 [1.63–1.73] |
| WebKit 27 | AES-CBC encrypt | 1.19 [1.16–1.21] | 1.79 [1.78–1.81] |
| WebKit 27 | AES-GCM encrypt | 2.28 [2.24–2.32] | 3.37 [3.33–3.39] |

For the native comparison, SubtleCrypto retains an imported key and completes one encryption at a time, including the Promise and result allocation. Cipherlet retains the key and writes into a reused output. Both use a 12-byte IV, 32 bytes of AAD and a 128-bit tag; both match Node before and after timing.

| Engine | Plaintext | JS vs SubtleCrypto | Wasm vs SubtleCrypto |
| --- | ---: | ---: | ---: |
| Chromium 159 | 64 B | 2.57 [2.48–3.05] | 6.13 [5.88–7.56] |
| Chromium 159 | 4 KiB | 0.12 [0.12–0.13] | 0.69 [0.67–0.73] |
| Chromium 159 | 64 KiB | 0.047 [0.042–0.060] | 0.28 [0.26–0.29] |
| WebKit 27 | 64 B | 53.59 [52.71–54.19] | 122.92 [119.75–127.33] |
| WebKit 27 | 4 KiB | 1.67 [1.63–1.68] | 4.15 [4.11–4.24] |
| WebKit 27 | 64 KiB | 0.59 [0.58–0.61] | 1.53 [1.51–1.60] |

## Measurement conditions

All contexts had 64 KiB message capacity and used 256-bit keys (two for XTS). Wasm used the shipped scalar kernels and available SIMD accelerators. Setup and compilation are outside retained-key timings. Public outputs were checked before and after timing.

A direction requires independent repeats with verified CPU placement, at most 25% total CPU activity and 20% on the sibling, ratio IQR at most 10%, each timing IQR at most 15%, and intervals on the same side of 1. The fresh-key runs missed one or more limits; the retained-key and browser rows are single series without verified idle repeats. The source checkout includes the commands in `bench/README.md`.

Measured Wasm: Clang 19, Binaryen, `simd128`. The module set digest covers the sorted filenames, each followed by a NUL byte and the 32-byte SHA-256 of the module.

Wasm module set SHA-256: `10f388770bc4831fe8686f12ff2b7eb16f4a449ebb12948fb0b9942776903532`.
