# Performance against reference libraries and native APIs

<!-- performance-inputs: bfdf49cadc7495d07a9f16f9fe2a0876d4d004121374c26568b419baf5d0fe8e -->

Development revision `a7ce6ea`, measured 2026-12-11 (UTC) on an x86-64 CPU. Each cell gives median paired **reference time / cipherlet time** and its 95% bootstrap interval. At the same message size, 1.20 means 20% higher throughput for cipherlet. These estimates are diagnostic: no comparison has two independently verified idle repeats.

## Node

### Retained single-operation Wasm sessions

AES-256-CBC encrypt uses only the forward AES binary. AES-256-GCM encrypt uses forward AES, scalar and SIMD counter kernels, and GHASH; raw IETF ChaCha20 XOR uses the SIMD binary alone. In each series the cipherlet session retains its key and reuses caller output. The references use their one-shot APIs; every timed call uses a fresh IV in its series. CBC and ChaCha use caller output with awasm. GCM with awasm and all Node/OpenSSL calls allocate results.

| Wasm session | Size | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: | ---: |
| AES-CBC encrypt | 64 B | 2.87 [2.82–3.29] | 4.45 [4.05–4.91] |
| AES-CBC encrypt | 4 KiB | 1.36 [1.16–1.62] | 0.36 [0.34–0.43] |
| AES-GCM encrypt | 64 B | 54.43 [48.21–61.50] | 4.51 [4.23–4.68] |
| AES-GCM encrypt | 4 KiB | 6.04 [5.95–6.57] | 0.55 [0.52–0.61] |
| ChaCha20 XOR | 64 B | 5.25 [4.90–6.24] | 15.51 [13.76–16.08] |
| ChaCha20 XOR | 4 KiB | 1.67 [1.61–1.84] | 2.29 [2.22–2.45] |

Latest of two independent runs of 15 adjacent pairs at 80 ms per side after 650 ms warmup. The repeat reversed the starting order. See [one mode and direction](usage.md#one-mode-and-direction) for the API.

### Interleaving two live AES-256-GCM keys

Two retained Wasm contexts share a two-page workspace and alternate keys every 4 KiB encryption. The references use their one-shot APIs with the same two keys and fresh nonces. Cipherlet reuses caller output; awasm and OpenSSL allocate results. Setup, including loading the awasm instance, is outside timing. Both keys match SubtleCrypto before and after the series.

| Cipherlet backend | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: |
| Wasm, shared instances | 4.93 [4.71–5.51] | 0.46 [0.43–0.51] |

Latest of two independent runs of 15 adjacent pairs of at least 100 ms per side after 800 ms warmup, with opposite starting orders.

### Fresh AES-256-GCM keys

Node 22, Linux x64. One timed operation opens a fresh key, encrypts one 4 KiB message with 32 bytes of AAD and a 12-byte nonce, and performs public cleanup. Cipherlet reuses caller outputs; the references allocate their results. Wasm compilation and construction of caller-owned slots are outside timing. The correctness check before timing initializes awasm’s cached instance; each subsequent encryption still does its key and message setup. Both sides match SubtleCrypto before and after timing.

| Cipherlet backend | vs noble-ciphers 2.4.0 | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: | ---: |
| JS | 1.45 [1.40–1.46] | — | 0.059 [0.056–0.064] |
| Wasm, prepared modules | — | 0.33 [0.33–0.34] | 0.035 [0.032–0.044] |
| Wasm, caller-owned exclusive instances | — | 2.52 [2.49–2.53] | 0.24 [0.24–0.25] |

Latest of two independent runs with 15 adjacent pairs of at least 80 ms per side after 650 ms warmup. The second process reversed the starting order. See the [usage example](usage.md#caller-owned-wasm-instances) for ownership.

### Retained keys

Node 22, Linux x64, noble-ciphers 2.4.0 and awasm-noble 0.1.4. Native means Node/OpenSSL 3.x for AES and ChaCha20, and libsodium 1.x for XChaCha20, Salsa20 and XSalsa20. Sizes are plaintext lengths. Each series used nine adjacent pairs of at least 40 ms per side after 300 ms warmup per implementation.

| Operation | Size | JS vs noble | Wasm vs awasm | JS vs native | Wasm vs native |
| --- | ---: | ---: | ---: | ---: | ---: |
| AES-CTR XOR | 4 KiB | 1.57 [1.45–2.03] | 3.38 [2.72–4.13] | 0.13 [0.11–0.14] | 0.52 [0.43–0.64] |
| AES-CBC encrypt | 4 KiB | 1.57 [1.46–1.91] | 1.34 [1.19–1.70] | 0.19 [0.17–0.21] | 0.35 [0.32–0.38] |
| AES-CBC decrypt | 4 KiB | 1.54 [1.43–1.58] | 2.44 [1.79–2.72] | 0.12 [0.11–0.15] | 0.44 [0.36–0.51] |
| AES-GCM encrypt | 64 B | 12.55 [10.92–13.06] | 58.76 [54.41–81.59] | 2.97 [2.89–3.76] | 4.80 [4.19–5.23] |
| AES-GCM encrypt | 4 KiB | 2.89 [2.77–3.86] | 7.11 [6.36–9.17] | 0.12 [0.10–0.16] | 0.57 [0.51–0.66] |
| AES-GCM decrypt | 4 KiB | 2.98 [2.50–3.44] | 6.23 [5.88–7.73] | 0.11 [0.11–0.12] | 0.55 [0.49–0.61] |
| AES-GCM encrypt | 64 KiB | 2.47 [2.43–3.35] | 2.85 [2.12–3.54] | 0.14 [0.12–0.16] | 0.63 [0.59–0.75] |
| AES-CCM encrypt | 4 KiB | Unavailable | Unavailable | 0.17 [0.17–0.18] | 0.44 [0.41–0.45] |
| AES-CCM decrypt | 4 KiB | Unavailable | Unavailable | 0.16 [0.16–0.17] | 0.42 [0.40–0.44] |
| AES-XTS encrypt | 4 KiB | Unavailable | Unavailable | 0.19 [0.18–0.20] | 0.85 [0.82–0.90] |
| AES-XTS decrypt | 4 KiB | Unavailable | Unavailable | 0.19 [0.18–0.19] | 0.62 [0.57–0.62] |
| AES-KW wrap | 32 B | 2.01 [1.75–2.43] | 1.56 [1.17–1.98] | 1.73 [1.66–1.82] | 2.93 [2.30–3.84] |
| AES-KW unwrap | 32 B | 1.89 [1.54–2.55] | 1.52 [1.40–1.98] | 1.87 [1.67–2.10] | 2.83 [2.80–3.27] |
| AES-KWP wrap | 32 B | 2.11 [1.44–2.48] | 1.41 [1.25–2.42] | 1.52 [1.26–1.78] | 2.81 [2.76–3.04] |
| AES-KWP unwrap | 32 B | 2.06 [1.54–2.32] | 1.82 [1.47–2.47] | 1.84 [1.30–2.01] | 3.22 [2.57–3.28] |
| ChaCha20 XOR | 4 KiB | 1.67 [1.65–1.84] | 1.67 [1.65–1.71] | 0.95 [0.85–1.13] | 2.65 [2.32–2.89] |
| ChaCha20-Poly1305 encrypt | 4 KiB | 2.02 [1.83–2.09] | 1.85 [1.85–1.87] | 0.54 [0.35–0.55] | 1.57 [1.54–1.70] |
| ChaCha20-Poly1305 decrypt | 4 KiB | 2.01 [2.00–2.07] | 1.86 [1.85–1.88] | 0.50 [0.48–0.51] | 1.52 [1.26–1.65] |
| XChaCha20 XOR | 4 KiB | 1.66 [1.63–1.68] | 1.70 [1.68–1.79] | 0.23 [0.23–0.23] | 0.63 [0.62–0.63] |
| XChaCha20-Poly1305 encrypt | 4 KiB | 2.02 [1.86–2.31] | 1.83 [1.71–1.89] | 0.21 [0.21–0.21] | 0.66 [0.65–0.67] |
| XChaCha20-Poly1305 decrypt | 4 KiB | 2.06 [1.85–2.07] | 1.83 [1.73–1.85] | 0.21 [0.21–0.21] | 0.66 [0.66–0.66] |
| Salsa20 XOR | 4 KiB | 1.72 [1.68–1.72] | 1.61 [1.60–1.63] | 0.24 [0.24–0.25] | 0.55 [0.50–0.55] |
| XSalsa20 XOR | 4 KiB | 1.71 [1.69–1.79] | 1.53 [1.39–2.03] | 0.25 [0.25–0.25] | 0.55 [0.55–0.56] |
| XSalsa20-Poly1305 (secretbox) encrypt | 4 KiB | 1.89 [1.88–1.92] | 1.85 [1.81–1.87] | 0.24 [0.23–0.25] | 0.68 [0.68–0.69] |
| XSalsa20-Poly1305 (secretbox) decrypt | 4 KiB | 2.03 [1.98–2.04] | 2.27 [2.04–2.30] | 0.25 [0.25–0.25] | 0.68 [0.68–0.69] |

Cipherlet retains expanded keys and reuses caller outputs. Noble and awasm use their one-shot APIs, including per-message setup. Both accept outputs for CTR, CBC and stream XOR; noble authenticated streams also accept outputs. Both allocate results for GCM and key wrapping, as does awasm for authenticated streams. Node includes per-message setup and output allocation. The libsodium adapter includes argument validation and reuses outputs. Neither reference library exposes a matching CCM or XTS API.

## Browsers

Linux x64, AES-256 encryption. Each comparison used nine alternating pairs of at least 55 ms per side after 400 ms warmup per implementation. The library comparisons use 4 KiB messages and the same library versions and output policies as Node.

| Engine | Operation | JS vs noble | Wasm vs awasm |
| --- | --- | ---: | ---: |
| Chromium 159 | AES-CTR encrypt | 1.12 [1.00–1.19] | 2.70 [2.65–2.71] |
| Chromium 159 | AES-CBC encrypt | 1.27 [1.24–1.38] | 1.09 [1.08–1.10] |
| Chromium 159 | AES-GCM encrypt | 2.63 [2.58–2.72] | 6.30 [6.22–6.58] |
| WebKit 27 | AES-CTR encrypt | 1.28 [1.24–1.31] | 1.67 [1.66–1.84] |
| WebKit 27 | AES-CBC encrypt | 1.27 [1.24–1.31] | 1.75 [1.74–1.76] |
| WebKit 27 | AES-GCM encrypt | 2.35 [2.29–2.45] | 3.58 [3.52–3.67] |

SubtleCrypto retains its imported key and completes one encryption at a time, including the Promise and result allocation. Cipherlet retains its key and reuses caller output. Both use a 12-byte IV, 32 bytes of AAD and a 128-bit tag, and match Node before and after timing.

| Engine | Plaintext | JS vs SubtleCrypto | Wasm vs SubtleCrypto |
| --- | ---: | ---: | ---: |
| Chromium 159 | 64 B | 3.07 [2.94–3.48] | 7.55 [7.20–8.85] |
| Chromium 159 | 4 KiB | 0.14 [0.13–0.17] | 0.89 [0.80–0.97] |
| Chromium 159 | 64 KiB | 0.069 [0.068–0.073] | 0.42 [0.40–0.52] |
| WebKit 27 | 64 B | 38.76 [37.82–39.04] | 74.59 [73.31–76.97] |
| WebKit 27 | 4 KiB | 0.98 [0.89–1.02] | 2.31 [2.16–2.35] |
| WebKit 27 | 64 KiB | 0.089 [0.086–0.098] | 0.22 [0.21–0.23] |

## Measurement conditions

All contexts used 64 KiB message capacity and 256-bit keys (two for XTS). The general Wasm factories used the scalar kernels and available SIMD accelerators. The single-operation entries used the kernels listed above. All public outputs were checked before and after timing.

A direction requires independent repeats with verified CPU placement, at most 25% total CPU activity and 20% on the sibling, ratio IQR at most 10%, each timing IQR at most 15%, and intervals on the same side of 1. These runs lack independently verified idle repeats. Commands are in `bench/README.md` in the source checkout.

Measured Wasm: Clang 19, Binaryen, `simd128`. The module set digest covers the sorted filenames, each followed by a NUL byte and the 32-byte SHA-256 of the module.

Wasm module set SHA-256: `10f388770bc4831fe8686f12ff2b7eb16f4a449ebb12948fb0b9942776903532`.
