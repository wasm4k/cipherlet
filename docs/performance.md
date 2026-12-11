# Performance against reference libraries and native APIs

<!-- performance-inputs: b1e579f4043fcb280919f967679e4fc35188cb5e4e84030298f0727845ad5c92 -->

Development build, measured 2026-12-11. Values are median reference time / cipherlet time with a 95% bootstrap interval. Above 1 favors cipherlet.

### Interleaving two live AES-256-GCM keys

Node 22, Linux x64, x86-64 CPU. Cipherlet shares one two-page Wasm workspace between two live keys and alternates keys every 4 KiB encryption. The references use their one-shot APIs with the same raw keys and fresh nonces; awasm already has its cached Wasm instance. Cipherlet reuses caller outputs. All setup of cipherlet contexts and initial loading of awasm are outside timing. SubtleCrypto checks both keys before and after timing.

| Cipherlet backend | vs awasm-noble 0.1.4 | vs Node/OpenSSL 3.x |
| --- | ---: | ---: |
| Wasm, shared instances | 5.05 [4.92–5.47] | 0.449 [0.443–0.465] |

Latest of two independent series of 15 alternating adjacent pairs of at least 100 ms per side after 800 ms warmup. The starting order was reversed in the repeat. Host activity exceeded the limits: the estimates are inconclusive.

Wasm module set SHA-256: `10f388770bc4831fe8686f12ff2b7eb16f4a449ebb12948fb0b9942776903532`.
