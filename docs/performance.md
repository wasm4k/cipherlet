# Performance against reference libraries and native APIs

<!-- performance-inputs: c9a148051e6f588a572f5d2b08a209be5f145d2a4042881ff6b068649b211742 -->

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

## Baseline coverage and interpretation

The comparison set is selected per algorithm rather than forcing one library into every row. Noble-ciphers 2.4.0 is the portable JavaScript baseline for AES-CTR, AES-CBC, AES-GCM, AES-KW, AES-KWP, ChaCha20, XChaCha20, Salsa20, XSalsa20, and their authenticated APIs. awasm-noble 0.1.4 is the Wasm baseline for the same families where its public API exposes the operation. Node 22 uses OpenSSL 3.x for AES-CTR, AES-CBC, AES-GCM, AES-CCM, AES-KW, AES-KWP, AES-XTS, and ChaCha20-Poly1305. Native libsodium is an optional baseline for XChaCha20, Salsa20, XSalsa20, and secretbox when the local adapter and shared library are installed. This environment did not provide a libsodium library, so those optional native comparisons were not measured rather than substituted with an unrelated API. asmCrypto 2.3.2 and StableLib 2.0.1 are retained as optional secondary AES JavaScript references.

Separate 15-by-80 ms probes measured the optional AES references at 4 KiB and
64 KiB. StableLib ratios ranged from 1.83x to 1.95x for JS CTR, 7.26x to
8.32x for Wasm CTR, 4.55x to 4.65x for JS GCM and 18.33x to 19.86x for Wasm
GCM. asmCrypto ratios ranged from 2.53x to 2.54x for JS CTR, 10.37x to
11.30x for Wasm CTR, 5.34x to 5.45x for JS GCM and 22.33x to 23.61x for Wasm
GCM. These are separate diagnostic probes because the libraries use different
key and destination lifetime policies, and they are not part of the bounded
release-CI matrix.

BearSSL, RustCrypto, BoringSSL, AWS-LC, LibreSSL, Mbed TLS, Zig, and rust-aes-wasm are retained as implementation and optimization references. Their APIs, memory models, or build targets differ from this package, so they are not presented as throughput baselines. hash-wasm publishes hashes, HMAC, and KDFs without AES or stream-cipher modes, so it has no comparable cipher row.

The long-run AES tables above use independent warmed processes and 21 adjacent paired 100 ms samples. The matrix below is the complete release-CI diagnostic run with nine paired samples of at least 15 ms after 100 ms warmup. It is useful for coverage and regression triage. Rows marked inconclusive failed the timing-spread or interval gate. Cipherlet setup and key expansion are outside the timed calls. Noble and awasm one-shot setup remains inside their calls.

## Complete algorithm coverage

The release-CI matrix covers every public algorithm at 4 KiB and 64 KiB where
the operation supports both sizes. The following diagnostic medians summarize
that run. Each `enc/dec` pair is encryption followed by decryption. `JS/noble`
compares the handwritten backend
with noble-ciphers. `Wasm/ref` compares the SIMD-enabled Wasm build with
awasm-noble for stream and AES modes, and with Node/OpenSSL for CCM and XTS.
Values above 1 favor cipherlet. These short nine-pair measurements are for
regression triage. Rows that fail the spread or confidence gate remain
inconclusive.

| Algorithm | SIMD target audit | JS/noble at 4 KiB | Wasm/ref at 4 KiB | JS/noble at 64 KiB | Wasm/ref at 64 KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| AES-CTR | cipherlet SIMD, awasm scalar | 2.33/2.51 | 3.09/3.07 | 2.24/2.33 | 3.29/3.17 |
| AES-CBC | cipherlet SIMD decrypt, awasm scalar | 2.14/3.48 | 1.42/1.42 | 2.05/2.13 | 1.31/2.14 |
| AES-GCM | SIMD on both | 4.57/4.95 | 6.21/5.70 | 3.40/3.48 | 3.13/2.82 |
| ChaCha20 XOR | SIMD on both | 1.86/1.82 | 2.30/1.91 | 1.54/1.46 | 1.36/1.43 |
| ChaCha20-Poly1305 | SIMD on both | 2.50/2.35 | 2.15/2.12 | 2.05/2.14 | 2.15/2.10 |
| XChaCha20 XOR | SIMD on both | 1.69/1.50 | 2.01/2.14 | 1.55/1.55 | 1.45/1.44 |
| XChaCha20-Poly1305 | SIMD on both | 2.40/2.39 | 2.23/2.60 | 2.04/2.12 | 2.04/1.98 |
| Salsa20 XOR | SIMD on both | 1.97/1.93 | 2.14/1.72 | 1.50/1.50 | 1.13/1.21 |
| XSalsa20 XOR | SIMD on both | 2.04/2.09 | 2.16/1.91 | 1.48/1.72 | 1.20/1.23 |
| XSalsa20-Poly1305 | SIMD on both | 2.17/2.10 | 1.96/2.61 | 1.80/2.00 | 1.99/1.68 |
| AES-KW | scalar wrapping path | 2.11/2.26 | 1.17/1.21 | n/a | n/a |
| AES-KWP | scalar wrapping path | 2.23/2.19 | 1.20/1.26 | n/a | n/a |
| AES-CCM | SIMD CTR, scalar CBC-MAC | n/a | 0.50/0.44 | n/a | 0.26/0.26 |
| AES-XTS | SIMD AES round paths | n/a | 1.01/0.69 | n/a | 0.21/0.17 |

The wrapping rows stop at 4 KiB because that is the largest release-CI key-wrap
fixture. CCM and XTS use native OpenSSL as the reference, so their bulk ratios
include the native AES implementation and hardware acceleration. Focused
15-pair repeats reproduce the same native gap and show Wasm gains of roughly
2.3x over the scalar XTS path. CPU profiles put more than 90% of CCM/XTS time
in AES kernels, with transfers below 3%, so no wrapper-only optimization was
accepted without a no-regression gain.

The diagnostic run used source commit `7aab0a583e718524b5529a4e9cc598058143d60e`,
Node 22 with OpenSSL 3.x, 100 ms warmup, nine alternating paired
samples of at least 15 ms, 256-bit keys and a 64 KiB capacity. Cipherlet keeps
prepared keys and caller outputs. Noble and awasm one-shot setup remains inside
their calls. The complete raw matrix stays in the release-CI artifact rather
than this tracked page.

Reference packages are `@noble/ciphers@2.4.0` and `@awasm/noble@0.1.4`.
Native comparisons use OpenSSL 3.x through Node crypto. OpenSSL adapters for
AES-KW, AES-KWP and ChaCha20-Poly1305 are available but were not selected in
this release matrix, whose reported rows for those modes use noble or awasm.
The audited awasm targets are scalar for AES-CTR, AES-CBC, AES-KW and AES-KWP,
and SIMD for
AES-GCM, ChaCha, XChaCha, Salsa and XSalsa. The benchmark records this feature
set instead of labeling scalar awasm binaries as SIMD references.

Standalone Poly1305 has no public cipherlet API and is therefore absent from
the public-operation matrix. It is exercised indirectly by the authenticated
ChaCha and Salsa rows. The internal kernel harness can compare it with awasm's
scalar Poly1305 target when kernel-level diagnostics are needed.

## Profile findings and optimization decisions

Profiles keep the remaining work focused on kernels rather than wrappers. Wasm
AES-GCM spends about 73% of samples in SIMD CTR and 19% in GHASH. ChaCha AEAD
spends about 44% in SIMD Poly1305 and 42% in the stream kernel. Salsa spends
about 84% in its SIMD stream kernel, with transfers around 13%. CCM spends
about 68% in CBC-MAC AES and 29% in CTR. XTS spends about 93% in the forward
SIMD AES kernel, with transfers near 3%.

The Salsa SIMD plus Poly1305 fusion candidate fit at 4,013 bytes but measured
about 1.00x in isolated A/B tests. Smaller unroll variants were slower and
larger variants exceeded the 4,096-byte module limit. These candidates were
discarded because none cleared the 20% repeatable-gain gate without a
regression.

Runtime source SHA-256: `72a1baf7bd9f2aaad2f01c9c628fbcaab5e2595fcca98ddf207ba8924fd19787`.
