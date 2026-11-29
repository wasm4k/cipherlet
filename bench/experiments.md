# Cipher implementation experiments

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
| ChaCha direct block output | Retained in the combined 2039-byte scalar module. Avoids a temporary keystream store/reload; private memory is rounded to complete blocks and only requested bytes reach the caller. |
| JS Poly1305 carry truncation | Retained. Thirteen-bit limbs bound each carry below 2^21. Integer truncation removes floating-point rounding instructions from V8's hot loop; independent polynomial tests cover reduction boundaries. |
| Manual ChaCha SIMD, one block or four blocks | Retained the four-block stream accelerator at 3224 bytes, sharing scalar Poly1305. Repeated stable browser calls exceeded the 20% gate. Scalar handles small inputs and unsupported engines; the one-block vector loop handles batch tails. |
| V8 CPU profiles and optimization traces | Cipher loops reached optimized code without recurring deoptimization in the sampled workload. Poly1305 arithmetic dominates JS AEAD; AES CBC time remains concentrated in its round function. Trace and profile overhead is excluded from performance gates. |
| ChaCha scalar double-round loop unrolling | Two- and five-iteration unrolls fit the cap but improved complete calls by at most a few percent. Keep the smaller loop. |
| AES output chunks reduced from 16 KiB to 4 KiB | Retained after two stable complete-call browser CBC improvements and bulk parity. Preallocate views during setup; preserve the full-capacity copy and scalar byte tails. Browser profiles still identify rounds as the primary cost. |
| AES paired-byte lookup table | Rejected. A stack-free variant fit the cap but its additional 256 KiB table slowed complete browser CBC operations. |
| AES three-round unroll and restricted key pointer | Both fit the cap; no reliable public-operation gain. Keep the existing round loop. |
| Scalar ChaCha instruction interleaving and key reloads | Interleaving widths compiled identically to each other; timings did not establish a gain over the current core. Key reloads reduced size slightly without a demonstrated speed benefit. |
| Integer JS CTR byte increment and word counter | No reliable small-input gain; the stable bulk word-counter case was at parity. Keep the existing counter path. |
| XChaCha through the existing block core | Retained. Removing feed-forward from a single scalar block yields HChaCha without another Wasm module or memory expansion. Preserve the original key in reserved state and derive each nonce independently. |
| Salsa four-block SIMD | Retained as optional `salsa-simd.wasm` (2423 bytes). Repeated stable Chromium raw-stream and secretbox cases exceeded the 20% gate. Scalar handles setup, small inputs, tails and unsupported engines; the full 64-bit counter carries across SIMD lanes. Other samples remained noisy. |
| Scalar ChaCha two-block interleaving, volatile key reloads and compiler passes | Two scalar blocks fit at 3819 bytes but slowed the stable screening case. Reloads showed no reliable gain; size/flatten passes produced the existing bytes. Full unrolling exceeded the cap. Keep the existing scalar core. |
| AES key-wrap loop inside the existing modules | Retained. Keeps the six wrap/unwrap passes in Wasm instead of crossing JS for each AES block, without another binary. Small-key and browser reference results remain mixed; repeat measurements before generalizing a speed gain. |
| CCM CBC-MAC placement | The initial separate block-call loop is superseded by the local chaining loop below. |
| Shared Poly1305 source | Scalar ChaCha bytes remain unchanged. Secretbox adds explicit partial-block handling in its own build; handwritten ES5 shares the arithmetic. Independent integer-polynomial oracles cover both tag layouts. |
| JS Poly1305 split integer accumulation | Retained. Carry after each five-product half sum, using unsigned shifts and explicit integer coercions. Products stay below 2^30 and half sums below 2^32. Two stable bulk Chromium ChaCha AEAD repeats improved by more than 20%; secretbox also showed a stable gain. Node and smaller inputs remained inconclusive. Long integer-polynomial cases cover repeated carries. |
| Scalar Wasm Poly1305 key reloads and carry ordering | Reloading 32- or 64-bit key limbs did not establish a gain. Carry reordering compiled to identical bytes. Keep the existing kernel. |
| SIMD dispatch for narrow AES counters | Retained with a per-chunk counter-boundary check. Reuses the existing SIMD core for CCM's 16/24-bit counters; scalar handles wrap and small chunks. Public CCM comparisons and counter-wrap tests cover the change. |
| CBC inverse SIMD reused for XTS decryption | Retained without changing a binary. Repeated stable Chromium bulk AES-256-XTS cases exceeded the 20% gate. Expand bitplanes from the data key once; retain scalar handling for small bodies, incomplete batches, ciphertext stealing and unsupported engines. Tests cover both key widths, dispatch boundaries and overlapping outputs. |
| Wasm key-wrap loop moved into handwritten JS integer core | Deferred. Correctness passed and profiling reduced JS wrapper overhead, but repeated complete-call timings remained noisy. The current wrapper stays until browser gains repeat. |
| Four-round Wasm AES unrolling transferred to JS | Rejected. Stable browser CBC cases were about 10% slower; retain the smaller JS round loop. |
| AES-style integer module for handwritten ChaCha/Salsa | Not retained. Correct vectors and valid asm.js compilation did not produce repeatable public-call gains; stable bulk AEAD cases were near parity. |
| AES eight-byte output tails transferred to ChaCha/Salsa/XTS | Not retained. The measured stream cases did not establish a gain; keep the existing chunk copies and byte tails. |
| Direct ECB option in the shared inverse kernels for XTS | Retained in the existing scalar/SIMD modules (3816/3966 bytes), with no new binary or SIMD implementation. Two stable Chromium repeats improved complete 4 KiB XTS decryption by roughly 15–19%; CBC decryption repeats were near parity. |
| JS-style local CBC-MAC chaining transferred to Wasm CCM | Retained. Keeps chaining words in locals and reduces `aes.wasm` to 3763 bytes. Combined with narrow-counter dispatch, stable Chromium 4 KiB encryption improved about 40% and decryption about 33%. Larger-message results also depend on chunk transfers; other repeats were noisy. |
| ChaCha/Salsa JS key reloads to shorten live ranges | Not retained. V8 already emits native rotates; reload experiments did not establish faster public operations. Keep the local key words. |
| Follow-up JS and inverse-kernel traces | Inverse SIMD reached TurboFan; tweak whitening accounted for roughly one fifth of sampled XTS decryption time. ChaCha JS remained concentrated in the stream loop without sampled deoptimization. XTS had an initial type-feedback deoptimization followed by optimized execution. Traces guide candidates but are excluded from timing decisions. |
| Fixed AES/XTS pages and a 52 KiB in-place window | Correctness, overlap, authentication, allocation and binary audits pass. AES uses one page with GCM disabled or two with GCM enabled; XTS uses one. The no-regression gate remains open: packed byte transfers still slow bulk CTR/GCM. A scratch experiment using temporary input views restored bulk CTR/GCM parity, but changes the no-view-allocation contract. |
| CCM decryption into caller output | Decrypts and computes CBC-MAC together using the existing fixed window, eliminating the second CTR pass for large messages. Authentication failure throws; callers must discard failed output. Save the received tag before overlapping writes. Two stable Chromium AES-256 repeats at 1 MiB measured 35–39% higher Wasm throughput and 50–54% higher JS throughput. Other runs were noisy; small JS calls have not established parity. |
| Fixed ChaCha/XChaCha and Salsa/XSalsa pages | One fixed 64 KiB page in both backends, independent of capacity; scalar/SIMD binaries enforce the same maximum. Reuse the AES transfer helper with 65,280-byte ChaCha and 65,216-byte Salsa windows. Preserve counter carries, Poly1305 state, secretbox's initial 32 key bytes and arbitrary overlap. Authenticated decryption checks ciphertext before writing plaintext. Correctness, allocation, memory, ES5/type and binary audits pass. This is a memory reduction, with the performance gate still open: stable Chromium 1 MiB ChaCha and XSalsa calls retained about 57–77% of prior Wasm throughput and 80–91% of prior JS throughput. Chunk input copies, including the extra ciphertext read before authenticated decryption, remain optimization work; bulk Wasm reference parity is still open. Both existing SIMD variants passed two stable Chromium repeats at 4 KiB and 1 MiB, with every 95% lower bound above 1.2× scalar. |
| StringZilla `ff22abc` nibble SIMD AES, regular and relaxed swizzles | Scratch adaptations fit at 2411/2433 bytes with no linear stack accesses and passed AES/CCM/key-wrap/XTS correctness checks. Two stable Chromium repeats of complete AES-256 encryption at 64 KiB retained only 44–47% of current CBC throughput and 55–57% of CCM throughput. Combining inverse/logarithm lookups reduced a follow-up to 2391 bytes, but Node CBC/CCM remained slower than our current core. Do not adopt for speed. The fixed-address S-box remains a size/security research reference; the prototypes retain our table-based key expansion and other kernels, so they do not establish constant-time AES. |
| StringZilla `ff22abc` table-free SIMD GHASH | A 918-byte scratch module passed AES tests, including partial blocks, long IV/AAD, overlap and tampering, using one fixed Wasm page. Two stable Chromium repeats of complete AES-256-GCM encryption at 64 KiB retained about 41% of current throughput. Keep the current GHASH tables for speed. A one-page GCM option would need an explicit memory/performance choice and matching scalar/JS implementations. StringZilla's native Node binding does not remove browser JS-to-Wasm input copies. |
| StringZilla-inspired GHASH tail handling and byte extraction | Retained in the existing modules. SIMD masks the last private block and extracts constant byte lanes; scalar pads its reserved tail once and pairs the two hash words. `ctr-simd.wasm` falls from 3793 to 3430 bytes and `ghash.wasm` from 1529 to 1326 bytes. Bulk browser throughput was near parity; no Wasm speed gain is established. Existing tables, page limits and scalar fallback remain. Every window tail width is checked against Node; structural, allocation and browser audits pass. |
| GHASH in the handwritten JS integer core | Retained. Pad the private tail before the full-block loop and visit one byte of each hash word per iteration. Two stable Node AES-256-GCM encryption repeats at 1 MiB improved about 8–10%; Chromium was near parity and later Node repeats were noisy. This does not establish a gain for every size or engine. Simple byte-copy loops replacing the existing packed transfers showed no reliable improvement and were not retained. |

Node gains do not imply browser gains. Ordinary ES5 execution remains supported
when asm.js optimization is unavailable. Some benchmark cases were noisy and do
not support a performance claim. The reference-wide speed requirement remains
open; CBC encryption and JavaScript CTR still need attention. See the
[reference guide](README.md) for upstream sources and benchmark setup policies.
ChaCha's scalar Wasm loses to awasm-noble for bulk raw streams. Benchmark the
optional SIMD configuration separately from its mandatory scalar fallback.
The retained SIMD configuration won the stable Node reference comparisons at
4 KiB. Browser reference results and later bulk repeats were mixed in stability;
they do not close the overall performance gate. Longer sampling cannot fix a
loaded or stalled browser host. Preserve unsuccessful runs rather than selecting
only favorable reports.

Salsa/XSalsa and secretbox correctness includes independent permutation and
integer-polynomial oracles. The optional Salsa accelerator satisfies the
retention rule in repeated bulk stream and AEAD cases; this does not establish
wins over every reference or message size. Key wrapping remains near parity in
some browser comparisons. Node native CCM/XTS is substantially faster in the
sampled complete-call workloads; their noisy ratios are not release claims.
