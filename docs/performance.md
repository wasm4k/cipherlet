# Performance against reference libraries and native APIs

<!-- performance-inputs: d8d920f7edc484f98e15eeadac10791a325ec4faca3bbcc2f958b6844ea6e85d -->

Development build, 2026-12-10. Each cell gives the median of paired **reference
time / cipherlet time** and its 95% bootstrap interval. Values above 1 favor
cipherlet. These are measurements of public operations.

### Fresh AES-256-GCM keys

Windows x64, Node 22, x86-64 CPU. One timed operation opens a
fresh key, encrypts one 4 KiB message with 32 bytes of AAD and a 12-byte nonce,
and performs public cleanup. Wasm compilation and construction of caller-owned
slots happen before timing. Cipherlet reuses caller outputs; the references
allocate their results. Both sides match SubtleCrypto before and after timing.

| Cipherlet backend | vs noble-ciphers 2.4.0 | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: | ---: |
| JS | 0.81 [0.77–1.09] | — | 0.05 [0.04–0.05] |
| Wasm, prepared modules | — | 0.45 [0.31–0.48] | 0.04 [0.04–0.06] |
| Wasm, caller-owned instances | — | 2.61 [2.54–2.63] | 0.31 [0.27–0.37] |

Each cell shows the latest of two or more independent runs with 15 alternating
adjacent pairs. Most used 650 ms warmup and 80 ms per side; the caller-owned
comparison with awasm used 1 s and 250 ms. None passed the host-load and spread
gates in two runs. Treat the estimates as inconclusive.

Wasm module set SHA-256: `10f388770bc4831fe8686f12ff2b7eb16f4a449ebb12948fb0b9942776903532`.
