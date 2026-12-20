# Performance against reference libraries and native APIs

<!-- performance-inputs: c66878d0fa41222bc269cc7dce224c8b50372c1ecd36608bb5b1ae214669cd67 -->

Measured 2026-12-20 with Node 22 on an x86-64 CPU. Tests used AES-256, random 4 KiB and 1 MiB inputs, a 1 MiB capacity, 500 ms warmup per implementation, and 21 adjacent paired 100 ms samples in each of two independent processes. Ratios are baseline time divided by cipherlet time. Values above 1 favor cipherlet. Intervals are paired bootstrap 95% intervals. A result marked inconclusive failed the timing-spread gate.

## Merged scalar sessions versus noble-ciphers 2.4.0

CTR and GCM use the standalone scalar AES mode kernels. CBC uses the scalar forward or inverse AES kernel. Cipherlet prepares and retains its key outside timed calls. Noble-ciphers expands its key inside each public call. These are public-operation throughput results.

| Mode and direction | 4 KiB ratio | 1 MiB ratio |
| --- | ---: | ---: |
| CTR encrypt | 4.07x [4.05–4.11], stable | 3.57x [3.54–3.65], stable |
| CTR decrypt | 4.06x [3.99–4.14], stable | 3.61x [3.55–3.64], stable |
| CBC encrypt | 3.20x [3.17–3.23], stable | 2.79x [2.70–3.02], inconclusive |
| CBC decrypt | 3.50x [3.47–3.54], stable | 3.20x [3.07–3.34], stable |
| GCM encrypt | 7.27x [7.10–7.44], stable | 5.24x [5.11–5.43], stable |
| GCM decrypt | 7.15x [7.04–7.43], stable | 5.28x [4.89–5.42], inconclusive |

The prior independent process reproduced stable CTR and GCM-encrypt gains. Its CBC and GCM-decrypt samples had wider spread. The comparison with the split scalar AES context stayed within noise, so these measurements show no clear throughput gain from replacing that context with the merged mode kernels.

## SIMD Wasm versus awasm-noble 0.1.4

The measured awasm targets were scalar AES-CTR, scalar AES-CBC, and SIMD AES-GCM. Cipherlet selected SIMD CTR for CTR, SIMD inverse AES for CBC decryption, and SIMD CTR plus SIMD GHASH for GCM. CBC encryption used scalar AES in both libraries. The second independent run produced stable intervals for every case below. The first run had matching direction and wider spread in several cases. These are public-operation measurements. Cipherlet setup and expanded keys are outside the timed calls, while awasm one-shot calls expand their key for each operation.

| Operation | Cipherlet target | awasm target | 4 KiB ratio | 1 MiB ratio |
| --- | --- | --- | ---: | ---: |
| CTR encrypt | SIMD CTR | scalar | 3.21x [3.15–3.28] | 3.27x [3.21–3.32] |
| CTR decrypt | SIMD CTR | scalar | 3.25x [3.20–3.33] | 3.34x [3.22–3.46] |
| CBC encrypt | scalar | scalar | 1.24x [1.23–1.27] | 1.18x [1.16–1.21] |
| CBC decrypt | SIMD inverse AES | scalar | 2.28x [2.25–2.33] | 2.23x [2.19–2.25] |
| GCM encrypt | SIMD CTR + SIMD GHASH | SIMD | 6.73x [6.54–6.97] | 2.99x [2.89–3.03] |
| GCM decrypt | SIMD CTR + SIMD GHASH | SIMD | 6.76x [6.62–6.82] | 2.87x [2.80–3.00] |

The reference's generated AES-CTR/CBC modules allocate 161 Wasm pages and GCM allocates 162 pages, about 10 MiB per module. The standalone cipherlet mode sessions use one page except GCM's two-page GHASH table. The split-context benchmark rows also use mode-specific contexts, so CTR and CBC use one page and GCM uses two. The ratios compare throughput with different memory footprints.

`hash-wasm` publishes hash, HMAC, and key-derivation algorithms without AES modes, so it cannot provide an equivalent cipher baseline. Noble-ciphers and awasm-noble provide matching AES operations in their public APIs. See the [hash-wasm algorithm list](https://github.com/Daninet/hash-wasm/blob/master/README.md).

Wasm module set SHA-256: `ef4eb5c300b87144f8611591eba62c43a342042efdc2381ca8b29c10afa085ab`.
