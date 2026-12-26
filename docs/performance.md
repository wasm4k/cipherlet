# Performance

<!-- performance-inputs: 8db99e3dba1db8111f4aba0bc0757bb41d55e4b6f52a79136179673be4012c48 -->

## 0.2.0 release checks (2026-12-26)

These Node 22 comparisons cover the corrected directional AES sessions and
the authenticated streams after the JavaScript Poly1305 and benchmark changes.
The ratios divide cipherlet throughput by reference throughput. Each cell
gives two independent medians with bootstrap 95% intervals in brackets. The
second process reversed the starting order. A cell is inconclusive if either
run or a matching control failed the spread checks.

All cases used 256-bit keys, 64 KiB capacity and 15 alternating adjacent pairs.
Cipherlet retained the key and reused the output. Noble-ciphers 2.4.0 and
awasm-noble 0.1.4 used one-shot calls with reusable output. Node/OpenSSL 3.x
set up each call and allocated its output. Sizes refer to plaintext bytes.

### Directional AES sessions

CBC decryption used `aes-inverse` with `inverse-simd` against scalar awasm.
CCM used `aes`, `ctr` and `ctr-simd` with a 12-byte nonce, 32-byte AAD and
16-byte tag. Each process used 1250 ms warmup and 180 ms samples. After noisy
4 KiB runs, two isolated repeats qualified for CCM. The 4 KiB CBC control
remained noisy.

| Wasm operation | Reference | 4 KiB | 64 KiB |
| --- | --- | --- | --- |
| AES-CBC decrypt | awasm | inconclusive | 2.15 [2.07–2.24], 2.18 [2.16–2.19] |
| AES-CCM encrypt | OpenSSL | 0.44 [0.43–0.45], 0.44 [0.43–0.44] | 0.27 [0.26–0.30], 0.29 [0.29–0.30] |
| AES-CCM decrypt | OpenSSL | 0.41 [0.40–0.42], 0.41 [0.38–0.42] | 0.24 [0.23–0.24], 0.25 [0.25–0.26] |

### Authenticated streams

Each row includes Poly1305. The runs used 800 ms warmup and 85 ms samples.
Both Wasm implementations selected SIMD. The earlier awasm stream results
below used a different output allocation policy.

| Operation | Backend / reference | 4 KiB | 64 KiB |
| --- | --- | --- | --- |
| ChaCha20 encrypt | JS / noble | 2.76 [2.67–2.77], 2.71 [2.51–2.77] | 2.65 [2.54–2.75], 2.66 [2.59–2.74] |
| ChaCha20 decrypt | JS / noble | 2.78 [2.71–2.80], 2.80 [2.78–2.83] | 2.62 [2.54–2.69], 2.59 [2.56–2.69] |
| ChaCha20 encrypt | Wasm / awasm | 1.64 [1.62–1.64], 1.71 [1.70–1.74] | 1.38 [1.37–1.39], 1.38 [1.37–1.38] |
| ChaCha20 decrypt | Wasm / awasm | 1.62 [1.60–1.71], 1.76 [1.73–1.79] | inconclusive |
| XChaCha20 encrypt | JS / noble | inconclusive | inconclusive |
| XChaCha20 decrypt | JS / noble | inconclusive | inconclusive |
| XChaCha20 encrypt | Wasm / awasm | inconclusive | inconclusive |
| XChaCha20 decrypt | Wasm / awasm | inconclusive | 1.35 [1.32–1.37], 1.36 [1.35–1.40] |
| XSalsa20 encrypt | JS / noble | 2.63 [2.56–2.66], 2.59 [2.52–2.68] | 2.70 [2.64–2.80], 2.55 [2.51–2.70] |
| XSalsa20 decrypt | JS / noble | 2.83 [2.72–2.86], 2.76 [2.66–2.90] | inconclusive |
| XSalsa20 encrypt | Wasm / awasm | 1.69 [1.64–1.77], 1.67 [1.64–1.71] | 1.27 [1.25–1.32], 1.26 [1.22–1.33] |
| XSalsa20 decrypt | Wasm / awasm | 1.72 [1.63–1.75], 1.61 [1.56–1.63] | inconclusive |

### Node 24 XSalsa20 follow-up

Two isolated runs compared SIMD Wasm with awasm-noble 0.1.4 at 64 KiB using
the same key and output policy, 1050 ms warmup and 15 adjacent 105 ms pairs.
The second run reversed the starting order. Both secretbox decryption
intervals include 1.00, so that comparison remains inconclusive.

| Operation | First median [95% interval] | Second median [95% interval] |
| --- | --- | --- |
| XSalsa20 raw encrypt | 1.050 [1.035–1.082] | 1.057 [1.043–1.066] |
| XSalsa20 raw decrypt | 1.045 [1.028–1.053] | 1.057 [1.031–1.068] |
| XSalsa20-Poly1305 encrypt | 1.033 [1.021–1.049] | 1.031 [1.022–1.041] |
| XSalsa20-Poly1305 decrypt | 0.998 [0.984–1.007] | 1.012 [0.994–1.026] |

## December 20, 2026 snapshot

**Node 22 · Chromium 159 · x86-64 CPU**

- At 4 KiB in Chromium, SIMD AES is 2.7× the awasm-noble AES-CTR target and 6.3× its SIMD AES-GCM target. At 64 KiB, SIMD AES-GCM is about 2.9× awasm-noble in both engines.
- JavaScript AES medians exceed noble-ciphers in both engines. Some Node cells have wide spread and are marked †.
- Undaggered SIMD Wasm medians exceed the matching awasm-noble SIMD targets on the shown ARX paths. The smallest Chromium margins are Salsa/XSalsa raw streams at 1.07–1.10× for 64 KiB.
- Native OpenSSL leads bulk AES, CCM and XTS under the complete-call policies described below.

References are noble-ciphers 2.4.0, awasm-noble 0.1.4, Node/OpenSSL 3.x, Chromium SubtleCrypto, and libsodium 1.x.

The tables show cipherlet throughput divided by the named reference. A value above 1.00 means cipherlet is faster. Each paired cell is encrypt/decrypt. **†** marks a run that failed the paired-sample spread gate. **n/m** means not measured. **—** means the reference has no matching API. The AES and stream rows use AES-256 where applicable, a 64 KiB capacity, 400 ms warmup, and eleven adjacent 60 ms paired samples on 4 KiB and 64 KiB messages. The key-wrap rows cover 4 KiB only and use 4 KiB capacity. Native rows use the call policies noted below. The libsodium rows use eleven 80 ms pairs after 400 ms warmup.

The authenticated stream rows in this snapshot predate the December 24 JavaScript Poly1305 change. The Poly1305 follow-up covers noble-ciphers 2.5.0 in Chromium.

Each timed call processes one complete message. Cipherlet prepares a context and key before timing and reuses caller output. Noble and awasm use their public adapters, including their setup and allocation behavior. Cipherlet exposes no chunked update/final operation, so these tables compare full-message APIs. AWASM target labels come from inspected binaries. SIMD rows use SIMD-enabled cipherlet builds and the selected runtime backend.

## One-shot / full-message API comparisons

### Noble-ciphers 2.4.0

JavaScript fallback divided by noble-ciphers throughput. Chromium and Node were measured in separate runs.

| Algorithm / operation | Cipherlet target | 4 KiB Node | 4 KiB Chromium | 64 KiB Node | 64 KiB Chromium |
| --- | --- | --- | --- | --- | --- |
| AES-CTR | JS | 1.80/1.82 | 1.19/1.19 | 1.77/1.74 | 1.08†/1.10 |
| AES-CBC | JS | 1.71/1.85 | 1.26/1.24 | 1.65/1.78 | 1.22/1.18 |
| AES-GCM | JS | 3.19/3.14 | 2.64/2.67 | 2.63†/2.61† | 2.22/2.28 |
| ChaCha20 | JS | 1.66/1.64† | 1.50/1.49 | 1.51/1.53 | 1.36/1.35 |
| ChaCha20-Poly1305 | JS | 1.98/1.98 | 2.10/2.09 | 1.88/1.88 | 1.78/1.80 |
| XChaCha20 | JS | 1.64/1.65 | 1.56/1.69† | 1.47/1.47 | 1.38/1.35 |
| XChaCha20-Poly1305 | JS | 2.03/2.06 | 2.14/2.16 | 1.86/1.88 | 1.83/1.74 |
| Salsa20 | JS | 1.73/1.74 | 1.67/1.65 | 1.51/1.50 | 1.46/1.46 |
| XSalsa20 | JS | 1.68/1.66 | 1.65/1.66 | 1.52/1.53 | 1.45/1.44 |
| XSalsa20-Poly1305 | JS | 1.91/2.02 | 2.01/2.11 | 1.95/1.92 | 1.87/1.79 |
| AES-KW | JS | 1.65/1.63 | 1.28/1.17 | n/m | n/m |
| AES-KWP | JS | 1.68/1.61 | 1.28†/1.19 | n/m | n/m |

### awasm-noble 0.1.4

Each pair compares a cipherlet Wasm backend with the awasm-noble target named in the row. AES-CTR and AES-CBC awasm targets are scalar. AES-GCM and ChaCha/Salsa-family targets contain SIMD instructions. The scalar column disables cipherlet SIMD during setup. The SIMD column measures the selected SIMD path on bulk inputs.

| Algorithm / operation | Cipherlet target | 4 KiB Node | 4 KiB Chromium | 64 KiB Node | 64 KiB Chromium |
| --- | --- | --- | --- | --- | --- |
| AES-CTR | scalar | 1.61/1.66 | 1.25/1.25 | 1.56/1.55 | 1.21/1.20 |
| AES-CTR | SIMD CTR | 3.11/3.13 | 2.71/2.70 | 3.11/3.12 | 2.71/2.69 |
| AES-CBC | scalar enc + dec | 1.35/1.42 | 1.10/1.12 | 1.30/1.34 | 1.04/1.07 |
| AES-CBC | scalar enc + SIMD inverse dec | 1.36/2.24 | 1.08/2.05 | 1.30/2.16 | 1.03/1.96 |
| AES-GCM | scalar | 3.25/3.23 | 3.00/3.00 | 1.59/1.55 | 1.37/1.32 |
| AES-GCM | SIMD CTR + GHASH | 5.97/5.96 | 6.26/6.25 | 2.91/2.90 | 2.96/2.90 |
| AES-KW | scalar | 1.26/1.27 | 1.03/0.95† | n/m | n/m |
| AES-KWP | scalar | 1.25/1.27 | 1.02/0.97 | n/m | n/m |
| ChaCha20 | scalar | 0.64/0.66† | 0.50/0.49 | 0.54/0.54 | 0.44/0.44 |
| ChaCha20 | SIMD | 1.67/1.76 | 1.43/1.38 | 1.40/1.39 | 1.21/1.22 |
| ChaCha20-Poly1305 | scalar | 1.00/1.00 | 1.03/1.07 | 1.10/1.07 | 0.86/0.84 |
| ChaCha20-Poly1305 | SIMD | 1.89/1.87 | 2.04/2.06 | 1.94†/1.97 | 1.71/1.62 |
| XChaCha20 | scalar | 0.68/0.67 | 0.54/0.54† | 0.54/0.54 | 0.44/0.44 |
| XChaCha20 | SIMD | 1.70/1.71 | 1.47/1.57† | 1.40/1.39 | 1.22/1.23 |
| XChaCha20-Poly1305 | scalar | 1.03/1.03 | 1.09/1.10 | 1.09/1.08 | 0.87/0.87† |
| XChaCha20-Poly1305 | SIMD | 1.87/1.88 | 2.09/2.16 | 1.96/1.99 | 1.68/1.61† |
| Salsa20 | scalar | 0.78/0.79 | 0.67/0.67 | 0.58/0.57† | 0.52/0.52 |
| Salsa20 | SIMD | 1.66/1.71 | 1.41/1.39 | 1.20/1.18 | 1.10/1.09 |
| XSalsa20 | scalar | 0.77/0.78 | 0.68/0.67 | 0.58/0.58 | 0.51/0.51 |
| XSalsa20 | SIMD | 1.57/1.59 | 1.39/1.39 | 1.17/1.17 | 1.07/1.07 |
| XSalsa20-Poly1305 | scalar | 1.12/1.13 | 1.19/1.15 | 1.16/1.15 | 0.93/0.88 |
| XSalsa20-Poly1305 | SIMD | 1.76/1.75 | 1.80/1.87 | 1.77/1.71 | 1.48/1.40 |

### Native Node APIs

Ratios compare complete Node calls with OpenSSL 3.x. OpenSSL creates a cipher, processes the input, finalizes and allocates its output on each operation. Cipherlet retains its prepared key and reuses output. CCM/XTS have no matching noble or awasm public API.

| Algorithm / operation | Cipherlet target | 4 KiB Node | 64 KiB Node |
| --- | --- | --- | --- |
| AES-CTR | JS | 0.15/0.15 | 0.05/0.05 |
| AES-CTR | scalar Wasm | 0.32/0.33 | 0.10/0.11 |
| AES-CTR | SIMD-enabled Wasm | 0.63/0.63 | 0.22†/0.22† |
| AES-CBC | JS | 0.27/0.16 | 0.21†/0.05 |
| AES-CBC | scalar Wasm | 0.51/0.30 | 0.44†/0.10† |
| AES-CBC | SIMD-enabled Wasm | 0.48/0.49 | 0.41†/0.15 |
| AES-GCM | JS | 0.16/0.14 | 0.13/0.05 |
| AES-GCM | scalar Wasm | 0.34/0.31 | 0.28/0.11† |
| AES-GCM | SIMD-enabled Wasm | 0.63/0.58 | 0.54/0.21 |
| AES-CCM | JS | 0.20/0.19 | 0.15†/0.13† |
| AES-CCM | scalar Wasm | 0.38/0.37 | 0.31/0.24† |
| AES-CCM | SIMD-enabled Wasm | 0.48/0.48 | 0.39†/0.31 |
| AES-XTS | JS | 0.20/0.20 | 0.06/0.06 |
| AES-XTS | scalar Wasm | 0.37/0.37 | 0.10/0.10† |
| AES-XTS | SIMD-enabled Wasm | 0.29/0.26 | 0.24/0.17 |
| AES-KW | JS | 0.81/1.10 | n/m |
| AES-KW | scalar Wasm | 1.47/2.01 | n/m |
| AES-KWP | JS | 0.80/1.09 | n/m |
| AES-KWP | scalar Wasm | 1.45/1.97 | n/m |

### Chromium SubtleCrypto

SubtleCrypto supports the matching AES-GCM encryption API here. It retains an imported CryptoKey and returns a new buffer for each awaited encryption. Cipherlet keeps synchronous key setup and reuses output.

| Algorithm / operation | Cipherlet target | 4 KiB | 64 KiB |
| --- | --- | --- | --- |
| AES-GCM encrypt | JS | 0.15 | 0.07† |
| AES-GCM encrypt | scalar Wasm | 0.45† | 0.18† |
| AES-GCM encrypt | SIMD-enabled Wasm | 0.89 | 0.41 |

### Native libsodium 1.x

The native adapter calls libsodium through N-API and reuses caller output. Cipherlet uses the same prepared-key policy as the other tables. This native comparison ran in Node only with eleven 80 ms paired samples after 400 ms warmup. A dagger marks samples with excessive spread.

| Algorithm / operation | Cipherlet target | 4 KiB Node | 64 KiB Node |
| --- | --- | --- | --- |
| ChaCha20 raw stream | JS | 0.22/0.22 | 0.18†/0.20 |
| ChaCha20 raw stream | SIMD Wasm | 0.60/0.62 | 0.53/0.56 |
| ChaCha20-Poly1305 authenticated | JS | 0.19†/0.20† | 0.18†/0.18 |
| ChaCha20-Poly1305 authenticated | SIMD Wasm | 0.68†/0.68† | 0.58/0.55 |
| XChaCha20 raw stream | JS | 0.22†/0.23 | 0.20/0.20 |
| XChaCha20 raw stream | SIMD Wasm | 0.65†/0.64 | 0.54/0.53† |
| XChaCha20-Poly1305 authenticated | JS | 0.22/0.19 | 0.17†/0.17† |
| XChaCha20-Poly1305 authenticated | SIMD Wasm | 0.65/0.71† | 0.59†/0.56† |
| Salsa20 raw stream | JS | 0.24/0.24 | 0.21/0.21 |
| Salsa20 raw stream | SIMD Wasm | 0.50/0.50 | 0.47/0.47 |
| XSalsa20 raw stream | JS | 0.24†/0.25† | 0.21†/0.20† |
| XSalsa20 raw stream | SIMD Wasm | 0.57†/0.57 | 0.44†/0.48 |
| XSalsa20-Poly1305 authenticated | JS | 0.24/0.24† | 0.17†/0.18† |
| XSalsa20-Poly1305 authenticated | SIMD Wasm | 0.64†/0.66† | 0.54/0.53† |

## Long-run AES session comparisons

The following AES-specific results use longer paired runs and remain separate from the current 4 KiB/64 KiB matrix. They used AES-256, 4 KiB and 1 MiB inputs, 500 ms warmup, and 21 adjacent 100 ms samples in each of two independent processes.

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

## Implementation and measurement notes

### JavaScript Poly1305 follow-up (2026-12-24)

The handwritten JavaScript fallback now uses 22-bit limbs and reduces two
blocks together for inputs of at least 256 bytes. In independent paired
comparisons against the previous implementation, qualified ChaCha20-Poly1305,
XChaCha20-Poly1305 and XSalsa20-Poly1305 cases ranged from 1.12–1.25× at 64 B,
1.19–1.31× at 256 B, 1.30–1.38× at 4 KiB, and 1.30–1.38× at 64 KiB across
Node 22, Chromium 159 and Firefox 159. Each process used 950 ms warmup and
fifteen adjacent 85 ms paired samples. Only rows passing the recorded host-load,
placement and spread gates contribute to these ranges. This comparison isolates
the JavaScript change. The separate Noble-ciphers 2.5.0 comparison used two
Chromium runs with 850 ms warmup and fifteen adjacent 75 ms pairs. Every row
below passed the load, placement and spread gates. The ranges combine encrypt
and decrypt medians across both runs. Node runs did not qualify consistently
under host load, so the external-reference table reports Chromium.

| Operation | 4 KiB Chromium | 64 KiB Chromium |
| --- | ---: | ---: |
| ChaCha20-Poly1305 | 1.30–1.33× | 1.22–1.25× |
| XChaCha20-Poly1305 | 1.30–1.31× | 1.21–1.23× |
| XSalsa20-Poly1305 | 1.61–1.82× | 1.30× |

hash-wasm provides hashes, HMAC and KDFs without AES or stream-cipher modes, so it has no comparable row. See the [hash-wasm algorithm list](https://github.com/Daninet/hash-wasm/blob/master/README.md). BearSSL, RustCrypto, BoringSSL, AWS-LC, OpenSSL, LibreSSL, Mbed TLS, Zig and rust-aes-wasm remain implementation research references. Their APIs or build targets do not provide matching public-call comparisons for this package.

### Secondary AES JavaScript references

Separate 15-by-80 ms probes at 4 KiB and 64 KiB produced the ranges below across message sizes and directions. Their key and destination lifetimes differ from the primary tables, so these measurements stay separate.

| Cipherlet candidate | Reference | Ratio range |
| --- | --- | ---: |
| AES-CTR / JS | asmCrypto 2.3.2 | 2.53–2.54x |
| AES-CTR / Wasm | asmCrypto 2.3.2 | 10.37–11.30x |
| AES-GCM / JS | asmCrypto 2.3.2 | 5.34–5.45x |
| AES-GCM / Wasm | asmCrypto 2.3.2 | 22.33–23.61x |
| AES-CTR / JS | StableLib 2.0.1 | 1.83–1.95x |
| AES-CTR / Wasm | StableLib 2.0.1 | 7.26–8.32x |
| AES-GCM / JS | StableLib 2.0.1 | 4.55–4.65x |
| AES-GCM / Wasm | StableLib 2.0.1 | 18.33–19.86x |

Long-run profiles attributed roughly 73% of Wasm GCM samples to SIMD CTR and 19% to GHASH. ChaCha AEAD attributed about 44% to stream processing and 44% to Poly1305. Salsa attributed about 84% to SIMD stream processing. CCM attributed 68% to CBC-MAC AES and 29% to CTR. XTS attributed about 93% to forward SIMD AES. These percentages are shares of sampled profiles.

An attempted fused CCM payload module fit at 3,188 bytes and passed CCM correctness and audit checks. Complete public calls ran at 0.65–0.79x the current implementation. A smaller Salsa round-loop module measured 0.96x for Salsa and 0.96–0.99x for XSalsa/secretbox before host-noisy rows were discounted. A JavaScript AES-CTR change that skipped redundant input loads stayed within about 1% of current code in Node and Chromium. These candidates were rejected.

Wasm module set SHA-256: `ef4eb5c300b87144f8611591eba62c43a342042efdc2381ca8b29c10afa085ab`.
Runtime source SHA-256: `a2b229c101bf59fb3314a9084b662688201be973b6b3cbe166efb7b72f7cc1d3`.
