# Performance against reference libraries and native APIs

<!-- performance-inputs: b1e579f4043fcb280919f967679e4fc35188cb5e4e84030298f0727845ad5c92 -->

Development revision `91e4b84`, measured 2026-12-11 on an x86-64 CPU. Each cell gives median paired **reference time / cipherlet time** and its 95% bootstrap interval. At the same message size, 1.20 means 20% higher throughput for cipherlet. **All estimates are inconclusive:** none has two repeats meeting the load, spread and confidence limits.

## Node

### Interleaving two live AES-256-GCM keys

Node 22, Linux x64, x86-64 CPU. Cipherlet shares one two-page Wasm workspace between two live keys and alternates keys every 4 KiB encryption. The references use their one-shot APIs with the same raw keys and fresh nonces; awasm already has its cached Wasm instance. Cipherlet reuses caller outputs. All setup of cipherlet contexts and initial loading of awasm are outside timing. SubtleCrypto checks both keys before and after timing.

| Cipherlet backend | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: |
| Wasm, shared instances | 5.05 [4.92–5.47] | 0.449 [0.443–0.465] |

Latest of two independent series of 15 alternating adjacent pairs of at least 100 ms per side after 800 ms warmup. The starting order was reversed in the repeat. Host activity exceeded the limits: the estimates are inconclusive.

### Fresh AES-256-GCM keys

Node 22, Linux x64. One timed operation opens a fresh key, encrypts one 4 KiB message with 32 bytes of AAD and a 12-byte nonce, and performs public cleanup. Cipherlet reuses caller outputs; the references allocate their results. Wasm compilation and construction of caller-owned slots are outside timing. The correctness check before timing initializes awasm’s cached instance; each subsequent encryption still does its key and message setup. Both sides match SubtleCrypto before and after timing.

| Cipherlet backend | vs noble-ciphers 2.4.0 | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: | ---: |
| JS | 1.50 [1.30–1.91] | — | 0.054 [0.048–0.059] |
| Wasm, prepared modules | — | 0.26 [0.23–0.31] | 0.036 [0.028–0.044] |
| Wasm, caller-owned exclusive instances | — | 2.76 [2.49–2.92] | 0.27 [0.24–0.28] |

Latest of two independent runs with 15 adjacent pairs of at least 80 ms per side after 650 ms warmup. The second process reversed the starting order. See the [usage example](usage.md#caller-owned-wasm-instances) for ownership.

### Retained keys

Node 22, Linux x64, noble-ciphers 2.4.0 and awasm-noble 0.1.4. Native means Node/OpenSSL 3.x for AES and ChaCha20, and libsodium 1.x for XChaCha20, Salsa20 and XSalsa20. Sizes are plaintext lengths. Each series used nine adjacent pairs of at least 40 ms per side after 300 ms warmup per implementation.

| Operation | Size | JS vs noble | Wasm vs awasm | JS vs native | Wasm vs native |
| --- | ---: | ---: | ---: | ---: | ---: |
| AES-CTR XOR | 4 KiB | 2.22 [1.68–2.68] | 3.13 [2.68–3.87] | 0.14 [0.13–0.22] | 0.58 [0.53–0.68] |
| AES-CBC encrypt | 4 KiB | 2.19 [1.92–2.81] | 1.32 [1.23–1.41] | 0.22 [0.19–0.29] | 0.43 [0.40–0.46] |
| AES-CBC decrypt | 4 KiB | 1.89 [1.70–2.18] | 2.36 [1.92–2.57] | 0.16 [0.12–0.18] | 0.54 [0.46–0.59] |
| AES-GCM encrypt | 64 B | 12.87 [11.84–15.12] | 53.53 [39.77–59.71] | 3.10 [2.72–3.68] | 5.48 [4.61–6.67] |
| AES-GCM encrypt | 4 KiB | 3.56 [3.33–4.29] | 7.16 [5.69–8.41] | 0.16 [0.14–0.18] | 0.60 [0.56–0.69] |
| AES-GCM decrypt | 4 KiB | 4.52 [3.30–5.80] | 6.16 [5.76–7.61] | 0.12 [0.11–0.15] | 0.61 [0.54–0.68] |
| AES-GCM encrypt | 64 KiB | 4.11 [2.52–4.71] | 3.26 [3.09–3.61] | 0.045 [0.037–0.052] | 0.70 [0.57–0.87] |
| AES-CCM encrypt | 4 KiB | Unavailable | Unavailable | 0.18 [0.14–0.22] | 0.42 [0.39–0.47] |
| AES-CCM decrypt | 4 KiB | Unavailable | Unavailable | 0.16 [0.13–0.16] | 0.43 [0.36–0.52] |
| AES-XTS encrypt | 4 KiB | Unavailable | Unavailable | 0.18 [0.15–0.22] | 0.86 [0.74–0.89] |
| AES-XTS decrypt | 4 KiB | Unavailable | Unavailable | 0.17 [0.15–0.23] | 0.61 [0.58–0.68] |
| AES-KW wrap | 32 B | 1.87 [1.77–2.03] | 1.48 [1.44–1.58] | 1.74 [1.63–2.09] | 2.86 [2.34–3.08] |
| AES-KW unwrap | 32 B | 2.31 [2.01–2.53] | 1.62 [1.38–1.87] | 2.07 [1.87–2.51] | 3.21 [2.78–3.68] |
| AES-KWP wrap | 32 B | 1.98 [1.91–2.13] | 1.62 [1.45–2.05] | 1.58 [1.34–1.95] | 2.42 [2.25–2.88] |
| AES-KWP unwrap | 32 B | 2.22 [1.87–2.32] | 1.84 [1.32–1.95] | 1.98 [1.62–2.32] | 3.09 [2.64–3.56] |
| ChaCha20 XOR | 4 KiB | 1.72 [1.43–1.89] | 1.82 [1.68–1.95] | 0.81 [0.61–0.99] | 2.94 [2.64–3.20] |
| ChaCha20-Poly1305 encrypt | 4 KiB | 2.09 [1.78–2.31] | 3.13 [2.69–3.23] | 0.53 [0.49–0.60] | 1.87 [1.44–2.27] |
| ChaCha20-Poly1305 decrypt | 4 KiB | 1.90 [1.78–2.11] | 2.95 [2.71–3.16] | 0.46 [0.42–0.56] | 1.64 [1.53–2.12] |
| XChaCha20 XOR | 4 KiB | 1.60 [1.40–1.79] | 1.90 [1.70–2.06] | 0.20 [0.17–0.24] | 0.66 [0.58–0.77] |
| XChaCha20-Poly1305 encrypt | 4 KiB | 2.08 [1.77–2.30] | 2.23 [1.88–2.53] | 0.18 [0.16–0.21] | 0.74 [0.64–0.76] |
| XChaCha20-Poly1305 decrypt | 4 KiB | 2.17 [1.81–2.47] | 2.19 [1.68–2.77] | 0.20 [0.18–0.25] | 0.71 [0.62–0.82] |
| Salsa20 XOR | 4 KiB | 2.03 [1.68–2.17] | 1.67 [1.52–1.77] | 0.25 [0.22–0.28] | 0.56 [0.51–0.57] |
| XSalsa20 XOR | 4 KiB | 1.78 [1.71–1.84] | 1.70 [1.33–1.85] | 0.24 [0.19–0.29] | 0.57 [0.51–0.65] |
| XSalsa20-Poly1305 (secretbox) encrypt | 4 KiB | 1.79 [1.70–1.99] | 1.95 [1.79–2.03] | 0.22 [0.20–0.27] | 0.70 [0.64–0.74] |
| XSalsa20-Poly1305 (secretbox) decrypt | 4 KiB | 2.16 [1.84–2.86] | 2.13 [1.92–2.34] | 0.25 [0.21–0.28] | 0.69 [0.62–0.73] |

Cipherlet retains expanded keys and reuses caller outputs. Noble and awasm use their one-shot APIs, including per-message setup. Both accept outputs for CTR, CBC and stream XOR; noble authenticated streams also accept outputs. Both allocate results for GCM and key wrapping, as does awasm for authenticated streams. Node includes per-message setup and output allocation. The libsodium adapter includes argument validation and reuses outputs. Neither reference library exposes a matching CCM or XTS API.

## Browsers

Linux x64, AES-256 encryption. Each comparison used nine alternating pairs of at least 55 ms per side after 400 ms warmup per implementation. The library comparisons use 4 KiB messages and the same library versions and output policies as Node.

| Engine | Operation | JS vs noble | Wasm vs awasm |
| --- | --- | ---: | ---: |
| Chromium 159 | AES-CTR encrypt | 1.22 [1.12–1.35] | 2.93 [2.77–3.14] |
| Chromium 159 | AES-CBC encrypt | 1.20 [1.03–1.46] | 1.20 [1.10–1.26] |
| Chromium 159 | AES-GCM encrypt | 3.60 [2.68–3.99] | 6.65 [5.73–7.17] |
| WebKit 27 | AES-CTR encrypt | 1.26 [1.12–1.43] | 1.70 [1.68–1.84] |
| WebKit 27 | AES-CBC encrypt | 1.25 [1.08–1.44] | 1.70 [1.65–1.91] |
| WebKit 27 | AES-GCM encrypt | 2.51 [2.39–2.64] | 3.84 [3.75–4.32] |

SubtleCrypto retains its imported key and completes one encryption at a time, including the Promise and result allocation. Cipherlet retains its key and reuses caller output. Both use a 12-byte IV, 32 bytes of AAD and a 128-bit tag, and match Node before and after timing.

| Engine | Plaintext | JS vs SubtleCrypto | Wasm vs SubtleCrypto |
| --- | ---: | ---: | ---: |
| Chromium 159 | 64 B | 2.82 [2.59–3.55] | 7.44 [6.44–8.04] |
| Chromium 159 | 4 KiB | 0.17 [0.16–0.30] | 1.03 [0.94–1.39] |
| Chromium 159 | 64 KiB | 0.073 [0.055–0.081] | 0.43 [0.37–0.62] |
| WebKit 27 | 64 B | 36.88 [32.72–38.85] | 77.29 [73.55–81.24] |
| WebKit 27 | 4 KiB | 1.06 [0.99–1.22] | 2.35 [2.24–2.57] |
| WebKit 27 | 64 KiB | 0.096 [0.090–0.108] | 0.22 [0.21–0.23] |

## Measurement conditions

All contexts used 64 KiB message capacity and 256-bit keys (two for XTS). Wasm used the scalar kernels and available SIMD accelerators. All public outputs were checked before and after timing.

A direction requires independent repeats with verified CPU placement, at most 25% total CPU activity and 20% on the sibling, ratio IQR at most 10%, each timing IQR at most 15%, and intervals on the same side of 1. The shared-key runs exceeded the host-load limit. The other runs lack independently verified idle repeats. Commands are in `bench/README.md` in the source checkout.

Measured Wasm: Clang 19, Binaryen, `simd128`. The module set digest covers the sorted filenames, each followed by a NUL byte and the 32-byte SHA-256 of the module.

Wasm module set SHA-256: `10f388770bc4831fe8686f12ff2b7eb16f4a449ebb12948fb0b9942776903532`.
