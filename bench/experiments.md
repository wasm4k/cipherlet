# AES implementation experiments

Compare complete public operations against the previous implementation with
fixed capacity, random fixtures and adjacent alternating samples. Require
repeatable stable gains before keeping a module split or SIMD variant. Raw
samples and experimental sources belong in scratch; these notes record decisions.

| Candidate | Outcome |
| --- | --- |
| BoringSSL Boolean inverse AES, eight blocks with manual SIMD | Retained as optional `inverse-simd.wasm` (3906 bytes). Repeated Chromium cases exceeded the 20% gate across all key lengths. Scalar inverse AES handles unsupported engines, small ciphertexts and tails. |
| asmCrypto-style integer typing and small AES tables in handwritten ES5 | Retained. Node bulk operations improved; Chromium was roughly at parity. Tables/state fell from 1,385,536 to 74,816 bytes. Preserve integer coercions and the asm.js directive when bundling. No C-to-JS translation. |
| StableLib-style small tables, bounded table views, word counter, JS GHASH unrolling | No consistent additional speed gain. Small tables are used by the retained integer core. |
| RustCrypto AES 0.8.4 fixslicing and compact variant | Compact scalar prototype fit at 3712 bytes but lost to existing SIMD CTR. Full and manually vectorized prototypes exceeded the module cap. |
| BearSSL scalar bitsliced AES | Fit at 2828 bytes but lost to existing SIMD CTR; the vectorized prototype exceeded the cap. |
| BearSSL multiplication GHASH; BoringSSL/AWS-LC portable multiplication | Correct stack-free adaptations fit after tuning, but reduced complete GCM throughput substantially. Keep the existing position-specific byte tables. |
| OpenSSL/LibreSSL/Mbed TLS nibble GHASH window idea | A position-specific adaptation reduced table memory to 8 KiB but was slower. |
| Portable AES table rotation and round-loop choices from existing references and Zig | Smaller or similar code without a repeatable throughput gain. Keep current scalar loops. |
| Zig AES backend behind aes-wasm | Direct backend reference measurements lost to current Wasm CTR/GCM. Published wrapper and native assembly timings do not establish compliant Wasm performance. |
| awasm one-shot, streaming, prepared clone and generated JS | Retained as public-API benchmarks. Generated JS remains reference-only. |
| All supported Wasm feature switches | Generated instructions matched the SIMD-only build; bulk memory added a data-count section without a throughput opportunity. Keep feature selection explicit. |

Node gains do not imply browser gains. Ordinary ES5 execution remains supported
when asm.js optimization is unavailable. Some benchmark cases were noisy and do
not support a performance claim. The reference-wide speed requirement remains
open; CBC encryption and JavaScript CTR still need attention. See the
[reference guide](README.md) for upstream sources and benchmark setup policies.
