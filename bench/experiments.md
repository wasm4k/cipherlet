# Cipher implementation experiments

Compare complete public operations against the previous implementation with
fixed capacity, random fixtures and adjacent alternating samples. Require
repeatable stable gains before keeping a module split or SIMD variant. Raw
samples and experimental sources belong in scratch; these notes record decisions.
See the [AES checkpoint decisions](#final-decisions-for-the-aes-checkpoints)
and the [follow-up experiments](#aes-follow-up-experiments) for the later trials.

| Candidate | Outcome |
| --- | --- |
| Backend setup without nested state objects or duplicate views | Retained. Backends return operations and shared byte/word views directly; JS setup no longer forwards to a second factory, and AES table/key setup loses two forwarding closures. Full-memory view counts fall from 6 to 2 for Wasm AES, 8 to 4 for JS AES, 6 to 2 for JS streams and 4 to 2 for Wasm streams. The AES asm.js body is unchanged. Warm paired setup results do not establish a general latency gain; allocation counts are deterministic. Small-call and bulk Node/Chromium/WebKit comparisons are mostly near parity or noisy. |
| Direct AES mode entry points | Not retained. Removing the Wasm mode dispatcher needs matching JS forwarding functions and shows no repeatable public-operation improvement at 16 or 256 bytes. Keep the current interface and its required scalar/SIMD boundary handling. |
| Direct Salsa stream reference | Retained with the shared-view change. Capture the chosen stream function once at setup. Two Chromium repeats remove most of the initial small JS Salsa regression; final bulk results are near parity. Bypassing the secretbox input-copy helper does not show a repeatable gain and is not retained. |
| Embedded Base64 decoding | Retained optional native `atob` with an ES5 character-code fallback. Repeated warmed Chromium decoding of actual payloads improves about 5× with `atob` and 2.3× with arithmetic over alphabet searches; Node and WebKit checks also favor these paths, with some noisy cases. Each byte entry decodes only once on import, so this does not improve cipher throughput. Both paths are checked over padding lengths, the complete alphabet and every shipped binary; no `Buffer` dependency. |
| BoringSSL Boolean inverse AES, eight blocks with manual SIMD | Retained as optional `inverse-simd.wasm` (3906 bytes). Repeated Chromium cases exceeded the 20% gate across all key lengths. Scalar inverse AES handles unsupported engines, small ciphertexts and tails. |
| asmCrypto-style integer typing and small AES tables in handwritten ES5 | Retained. Node bulk operations improved; Chromium was roughly at parity. Tables/state fell from 1,385,536 to 74,816 bytes. Preserve integer coercions and the asm.js directive when bundling. No C-to-JS translation. |
| StableLib-style small tables, bounded table views, word counter, JS GHASH unrolling | No consistent additional speed gain. Small tables are used by the retained integer core. |
| RustCrypto AES 0.8.4 fixslicing and compact variant | Compact scalar prototype fit at 3712 bytes but lost to existing SIMD CTR. Full and manually vectorized prototypes exceeded the module cap. |
| Eight-block RustCrypto-style fixsliced SIMD AES | Two current prototypes were 5005 and 6328 bytes after optimization, and both failed AES-128/192/256 vector checks. No performance run was warranted under the size and correctness gates. |
| Grouped-round handwritten JavaScript AES-CTR | A fixed-counter-mask path matched 15,228 candidate-path cases across all AES key lengths, counter widths 8–128, partial lengths and in-place output. The two host-qualified Chromium rows measured 1.18x for 64 KiB CTR and 1.14x for 4 KiB GCM, below the 1.20x threshold. Node and Firefox rows did not establish stable, load-qualified gains. Keep the current path. |
| BearSSL scalar bitsliced AES | Fit at 2828 bytes but lost to existing SIMD CTR; the vectorized prototype exceeded the cap. |
| BearSSL multiplication GHASH; BoringSSL/AWS-LC portable multiplication | Correct stack-free adaptations fit after tuning, but reduced complete GCM throughput substantially. Keep the existing position-specific byte tables. |
| OpenSSL/LibreSSL/Mbed TLS nibble GHASH window idea | A position-specific adaptation reduced table memory to 8 KiB but was slower. |
| Portable AES table rotation and round-loop choices from existing references and Zig | Smaller or similar code without a repeatable throughput gain. Keep current scalar loops. |
| Zig AES backend behind aes-wasm | Direct backend reference measurements lost to current Wasm CTR/GCM. Published wrapper and native assembly timings do not establish compliant Wasm performance. |
| awasm one-shot, streaming, prepared clone and generated JS | Retained as public-API benchmarks. Generated JS remains reference-only. |
| All supported Wasm feature switches | Generated instructions matched the SIMD-only build; bulk memory added a data-count section without a throughput opportunity. Keep feature selection explicit. |
| ChaCha direct block output | Retained in the combined 2039-byte scalar module. Avoids a temporary keystream store/reload; private memory is rounded to complete blocks and only requested bytes reach the caller. |
| Earlier JS Poly1305 carry truncation | Historical. The 13-bit limb loop passed the original carry-boundary checks and was later superseded by the six-limb implementation below. |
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
| Earlier JS Poly1305 split integer accumulation | Historical. The ten-limb two-pass schedule improved stable bulk Chromium AEAD and secretbox calls, then was superseded by the six-limb paired update below. |
| JS Poly1305 six-limb paired update | Retained. Six 22-bit limbs replace the earlier two-pass schedule, with paired reduction for inputs of at least 256 bytes. Qualified comparisons against the prior implementation improved 1.12–1.38x across sizes and engines, with no qualified regression. Two Chromium runs against noble-ciphers 2.5 measured 1.21–1.82x at 4 and 64 KiB. See the performance snapshot for the full ranges and sampling details. |
| Scalar Wasm Poly1305 key reloads and carry ordering | Reloading 32- or 64-bit key limbs did not establish a gain. Carry reordering compiled to identical bytes. Keep the existing kernel. |
| SIMD dispatch for narrow AES counters | Retained with a per-chunk counter-boundary check. Reuses the existing SIMD core for CCM's 16/24-bit counters; scalar handles wrap and small chunks. Public CCM comparisons and counter-wrap tests cover the change. |
| CBC inverse SIMD reused for XTS decryption | Retained without changing a binary. Repeated stable Chromium bulk AES-256-XTS cases exceeded the 20% gate. Expand bitplanes from the data key once; retain scalar handling for small bodies, incomplete batches, ciphertext stealing and unsupported engines. Tests cover both key widths, dispatch boundaries and overlapping outputs. |
| Wasm key-wrap loop moved into handwritten JS integer core | Initially deferred: correctness passed and profiling reduced wrapper overhead, but complete-call timings remained noisy. Superseded by the repeated stable JS key-wrap measurements below. |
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
| Profile-guided scalar AES byte offsets | Retained in forward, inverse and CTR Wasm. Mask the byte offset directly instead of scaling a byte index. Complete scalar AES-256 calls improved about 9–10% in stable Node samples and 4–9% in stable Chromium samples; some AES-128/bulk repeats were noisy. The three scalar binaries shrink by 1008 bytes before adding XTS whitening. The analogous JS rewrite improved Node but consistently lost 2–4% in Chromium, so it is excluded. Smaller round loops also failed to improve throughput. |
| XTS forward SIMD and core whitening | Retained. Optional `forward-simd.wasm` reuses the existing Boolean rounds and bitplane layout, with independent scalar fallback and one-page memory. Each key width and size at 4 KiB/1 MiB passed the 20% gate in two stable Chromium pairs against the improved scalar implementation; noisy pairs remain inconclusive. Combined encryption improved about 79–87% against the previous public operation. A shared CTR/ECB binary fit but slightly slowed CTR/GCM; the separate 3435-byte build preserves the original CTR/GCM binary. Whitening moves into the existing cores; JS inverse now supports ECB directly. All accelerator combinations, dispatch boundaries, stealing tails and overlap are covered. |
| Poly1305 explicit integer multiplication | Retained. V8 code inspection exposed speculative multiplication-overflow checks. `Math.imul`, with an exact ES5 multiplication fallback for these bounded limbs, improved stable Chromium ChaCha AEAD samples by about 3–8%; 4 KiB secretbox encryption improved about 10%. Other sizes and repeats were near parity or noisy. The fallback is checked against the independent polynomial oracle. A larger floating-point limb experiment was slower; a separate asm.js core offered no compelling additional gain. |
| JS key-wrap passes inside the integer core | Retained after the previously deferred approach produced repeated stable browser gains. Both KW/KWP directions improved in stable 32/256-byte repeats; some larger cases remained noisy. Use a running semiblock counter, avoiding per-block wrapper calls and byte moves. RFC, Node, SubtleCrypto, tamper and overlap checks pass. |
| Fixed-window transfer follow-up | Retained computing the destination word index once per packed batch. Stable bulk raw-ChaCha pairs showed small gains, roughly 2–5%; authenticated and other-family results vary. Byte loops, larger/reversed batches and widened index arithmetic did not establish a better general path. One anomalous Node decryption regression did not repeat in isolated pairs. This does not recover the entire cost of bounded-window copies. |
| Scalar CTR first-round cache and private tails | Retained in the existing module, now 3224 bytes. Cache twelve invariant first-round table reads, refresh on high-word carry, correct narrow-counter prefixes only on wrap, and XOR the reserved full tail block. Stable bulk AES-256 CTR/GCM pairs improved roughly 4–7% in Node and 2–4% in Chromium. AES-128/192 also improved in stable browser pairs. Some 16-byte calls lost 1–3%; bulk SIMD calls remain near parity. Expanded tests cover all 128 counter widths, carry, partial blocks and overlap. V8's optimized CTR code shrank from 6008 to 5304 native bytes. |
| Salsa scalar and SIMD loop unrolling | Retained factor five in scalar (3391 bytes) and factor two in SIMD (3285 bytes). Repeated scalar raw-stream pairs improved about 7–10% in Node and 4–7% in Chromium; scalar secretbox improved about 3–9%. Applying the finding to the existing SIMD loop gave smaller raw-stream and secretbox gains; some bulk secretbox repeats were near parity. Both directions at 4 KiB/1 MiB pass the 20% SIMD gate against the improved scalar implementation in two stable Chromium repeats. The corresponding ChaCha SIMD experiment exceeded the module cap at 4246 bytes and is excluded. |
| Scalar profile follow-up: GHASH, Poly1305 and inverse AES | Hot loops reached TurboFan without recurring cipher deoptimization. Direct GHASH byte offsets and volatile paired loads did not establish a repeatable public GCM gain; shorter loops lost. Wider Poly1305 locals lost in Node. Inverse ciphertext reloads and stream pointer-end loops did not improve consistently. Volatile final AES key loads produced identical binaries. Retain the previous implementations; native register spills alone do not justify a source change. |
| Scalar ChaCha invariant first columns and two-iteration unrolling | Retained. Three of the first four quarter rounds are independent of the block counter and can be reused within a window. Stable browser 4 KiB calls improve about 3–4%; bulk gains are smaller or noisy. The combined scalar module is 2800 bytes after the Poly1305 load change. A separate small-block function fits but does not establish a further gain. |
| ChaCha SIMD constant byte swizzle | Retained at 3202 bytes. V8 reuses the rotate mask; optimized Node native code shrinks from 3948 to 3816 bytes, with fewer constant-construction instructions. Repeated browser raw calls improve roughly 4–10%; authenticated gains depend on size. Shift-only rotations lose in Chromium, and a setup-loaded mask offers no advantage over the constant form. |
| Poly1305 full-width input loads | Retained in both scalar stream modules. Two 64-bit loads simplify limb extraction and save 14 bytes per module. Stable authenticated cases improve a few percent; others remain near parity. Independent polynomial tests still cover carries, reduction and partial blocks. Reducing multiplication count with pair products does not consistently beat this simpler change. |
| Two double rounds per handwritten JS iteration | Retained for ChaCha and Salsa. Isolated raw calls improve about 2–6% in stable browser samples and also improve in Node; authenticated gains are smaller or near parity. Factor-five unrolling and changing output word indices offer no consistent advantage. |
| Smaller SIMD working sets, batched authentication and external XOR | Rejected. One/two-block vector layouts reduce register pressure but slow public operations. Fully unrolled one-block ChaCha fits yet is substantially slower. Two-block SIMD Poly1305 fits inside the existing modules but slows complete AEAD calls. Moving raw XOR into JS to avoid the input copy also loses. Sixteen additional allocation-free transfer rewrites establish no repeatable replacement. |
| V8 transfer/core attribution with allocation-free copies | Optimized native instructions include scalar rotates, packed SIMD arithmetic and native 64-bit Poly1305 multiplies. Node bulk ChaCha SIMD spends roughly half its sampled time in the cipher and half in JS transfers; authenticated decryption splits time between transfers, stream rounds and Poly1305. AES remains more concentrated in Wasm. Warmup deoptimizations settle; no recurring hot-cipher deoptimization explains the reference gap. Chromium confirms optimized tiers, with unattributed profiler samples reported separately. |
| Temporary views for bounded input copies | The API now permits temporary typed-array views sharing existing buffers. Bulk copies use native `set` with a bounded `subarray`, while small tails retain the byte path. Fixed pages, caller outputs and no new data buffers remain enforced. The final Chromium raw ChaCha profile spends about 81% in Wasm and 17% in JS transfers, versus 54% and 45% with the strict copy path. Isolated bulk Chromium pairs improve raw ChaCha/XSalsa roughly 67–73%, authenticated encryption about 35%, and authenticated decryption about 70%. AES gains are smaller and mode-dependent. Profiles are collected separately from these timings. |
| Monocypher radix-2^32 Poly1305 | Retained in the existing scalar stream modules, with two blocks per loop iteration. Clamped key words permit 64-bit product sums without overlapping input-limb extraction or 128-bit helpers. Stable paired browser AEAD cases improve roughly 6–9%; other repeats are noisy. ChaCha/Salsa are 3149/3742 bytes. Independent polynomial tests cover mixed words, repeated carries, split updates and canonical reduction; secretbox covers partial blocks. The smaller one-block and pair-product variants do not establish a better overall result. |
| Reusable forward AES ShiftRows mask | Retained in CTR and its existing ECB build. Constant `swizzle` reuses the permutation across eight bitplanes; optimized Node instructions shrink from 3952 to 3832 bytes, with fewer mask constructions. Stable paired browser CTR/GCM cases improve roughly 8–12%. XTS repeats remain noisy. The inverse and row-permutation experiments produce unchanged binaries. |
| Earlier SIMD dispatch and bounded output views | Retained. Existing accelerators start at 256 bytes; scalar handles smaller calls, incomplete batches and counter boundaries. Outputs of 256–4095 bytes can use a temporary view over private memory when shorter than the preallocated payload. Stable repeated 1500-byte browser cases improve raw ChaCha by about 3x, secretbox by about 2x and JS raw ChaCha decryption by about 1.5x. Other directions and repeats remain qualified. These comparisons retain a fixed larger capacity; an exact-capacity output already had a native copy path. |
| Further scalar unrolling, direct caller-word JS output and tiny SIMD dispatch | Not retained. A factor-three scalar ChaCha screening gain does not repeat; wider unrolls offer no consistent improvement. Direct caller-word JS output regresses a stable 4 KiB case without a repeatable general gain. ChaCha's one-block SIMD path at 64–192 bytes gives modest or noisy results without a reliable 20% lower bound. Keep the existing scalar kernel and the full four-block SIMD cutoff. |
| Large CCM encryption with MAC and CTR in each window | Not retained. It avoids a second input copy but changes the mode/key working set more frequently. Stable browser screening pairs lose roughly 5–6% in both backends. Keep the existing encryption passes; this experiment does not change CCM decryption. |
| Retention checks with individual changes removed | Keep the radix-2^32 Poly1305 core, forward AES mask, 256-byte SIMD cutoff and bounded output views. Isolated output-copy repeats improve 1500-byte ChaCha AEAD by about 65% in Wasm and 21% in JS, with a larger fixed capacity. A small 4 KiB copy-path regression signal does not repeat; later stable bulk controls include parity. The earlier Node CCM decryption slowdown also does not repeat: two stable 1 MiB pairs improve about 3–6%. This supports retention, not a gain for every operation or engine. |
| Reordered output-copy bounds and output `subarray` | Not retained. Swapping the bound checks gives parity or inconsistent small changes. Replacing the private view constructor with `subarray` loses in stable packet/4 KiB cases without a repeatable bulk benefit. Preserve the existing bounded constructor path and preallocated bulk views. |
| Scalar AES final-round table reuse and round-key byte cursors | Not retained. Reusing S-box bytes in the existing forward tables adds masks and grows optimized CTR native code; stable public repeats include parity. Byte-address key stepping shrinks the Wasm files slightly but does not shrink optimized native code, and one stable bulk CTR repeat loses about 7%. Correctness and structural audits pass; neither establishes a repeatable speed gain. |
| Two complete multiplication passes in JS Poly1305 | Retained. Adapt BearSSL's five-product pass schedule to the existing ten-limb state, carrying across all ten limbs in each pass before folding both final carries. Repeated stable Chromium 4 KiB ChaCha AEAD cases improve about 6–8% for encryption and 11–13% for decryption; bulk gains vary by operation. Node and other repeats include noisy results. CPU profiles identify Poly1305 as roughly half of JS AEAD time; no recurring hot-loop deoptimization appears. Independent polynomial checks cover extreme accumulator states, partial blocks and ES5 multiplication. |
| Clamp-aware Poly1305 sums and late carry addition | Correct alternatives, not retained alongside the selected two-pass schedule. Clamping proves that nine full limb sums fit in 32 bits; only the first requires splitting. These variants improve some stable cases but do not establish a repeatable advantage over the selected schedule. Adding the carry last in the two-pass version instead loses about 5–7% in stable Node/browser pairs. Fewer source operations or smaller JIT code alone do not determine the choice. |
| Reuse two scalar Salsa columns and unroll the nine remaining double rounds in threes | Retained. The two columns depend only on the key and nonce within a window. The module shrinks from 3742 to 3362 bytes. Two stable Chromium 4 KiB raw-decrypt runs gained about 3–5%; WebKit gained about 6% in that case. The 64-byte XSalsa raw-decrypt path lost about 1–2%. The bulk SIMD controls included parity; the SIMD module is unchanged. Keeping five double rounds per loop instead grew the candidate to 4079 bytes without a larger demonstrated gain. |
| Narrow four Poly1305 products involving the top accumulator limb | Not retained. Clamping makes 32-bit products sufficient, but each scalar module grew by 29 bytes and V8 generated a larger update loop. All eight stable scalar ChaCha AEAD results in two independent Chromium runs included parity. A separate carry reorder generated identical Wasm. |
| Bounded native output copies for uneven lengths above 4 KiB | Retained in the shared transfer helper. The previous chunk path could copy a tail of up to 4095 bytes individually. Repeated stable Chromium 8191-byte calls improve raw ChaCha by about 85–92% and its AEAD encryption by about 44–45%; XSalsa raw encryption improves about 69–76%. JS and AES gains are smaller and workload-dependent. Aligned 4 KiB controls include parity. Tests cover larger capacities, unaligned buffers, overlap and caller output suffixes. |
| Extended-nonce and Poly1305 key preparation inside existing Wasm modules | Retained without new modules or memory. Reuse the unchanged scalar permutation for HChaCha/HSalsa, restore the master key each call, and perform scratch clearing and authenticator initialization in Wasm. Repeated stable Chromium 64-byte raw extended-nonce calls improve about 11–19%; the separate authenticator setup change improves small ChaCha decryption by about 6–8% and secretbox decryption by about 3–4%. Bulk results mostly include parity. Combined scalar ChaCha/Salsa sizes are 3786/3970 bytes; SIMD binaries and numerical kernels are unchanged. Rebuild matching wrappers and binaries. |
| Cached private output view | Not retained. One cached view reduces allocation on repeated lengths but does not establish a repeatable public-operation gain over constructing a bounded view. Some JS samples regress. Keep the simpler native-copy path. |
| Broad V8 properties, allocation and native-code audit | All 14 public operation families were profiled in both directions on JS, scalar Wasm and SIMD Wasm. Contexts have fast properties and shared maps; selected cipher property caches settle to monomorphic accesses. No recurring hot-cipher deoptimization appears after warmup. Optimized native code contains scalar rotates, SIMD arithmetic and 64-bit Poly1305 multiplies. Separate transient-allocation profiles attribute most operation allocations to permitted bounded views; runtime checks reject new data buffers. These findings do not establish a universal speed advantage. |
| Broad reference refresh after wrapper changes | Node and Chromium comparisons cover both directions at 4 KiB/1 MiB, with 32-byte/4 KiB wrapping and Node/OpenSSL CCM/XTS. JS generally leads noble and SIMD Wasm generally leads shipped awasm in stable samples, but 4 KiB browser KW unwrap trails awasm by about 1% and some runs are noisy. A Salsa Wasm browser reference run missed the host-idle gate and remains diagnostic. Native CCM/XTS remain substantially faster. Compare the measured public API policies; do not infer setup-free or cross-engine wins. |
| Final wrapper controls | The 234-case Node baseline matrix includes all operation families at small, uneven and bulk lengths. A roughly 7% small scalar GCM decryption loss does not repeat in isolated pairs: repeats measure about 0.6% slower and 1.1% faster. Small XSalsa JS controls also return to parity in two isolated repeats. The broad browser run missed the initial idle gate and remains diagnostic; retention rests on the earlier isolated repeats. A final uneven-length ChaCha CPU profile attributes about 91% of samples to Wasm, consistent with the measured reduction in wrapper cost. |
| SIMD ChaCha invariant columns and a second reusable rotation mask | Retained in the existing accelerator at 3952 bytes. Compute three counter-independent first columns with scalar arithmetic and broadcast their results; use constant byte swizzles for both 8- and 16-bit rotates. Two stable Chromium repeats improve 4 KiB/1 MiB raw calls roughly 7–9% and authenticated calls roughly 3–5%. A WebKit run improves raw calls about 3%; bulk AEAD includes parity and noise. A vector-only cache needs 4095 bytes without a compelling general advantage. Scalar fallback and small-block behavior remain covered by the same vectors. |
| Word extraction and tag packing in JS Poly1305 | Retained. Extract the clamped key limbs from four words and add the pad to four packed tag words using exact 33-bit sums. Two stable Chromium repeats improve 64-byte ChaCha AEAD about 6–7% and secretbox about 4–9%; bulk calls remain near parity. Node also improves small calls. Added independent checks cover carries across every 32-bit tag boundary, canonical reduction and the ES5 multiplication fallback. The multiplication loop is unchanged. |
| JS Poly1305 22-bit limbs and paired blocks (2026-12-24) | Retained. Six 22-bit limbs replace the prior ten 13-bit limbs, with two-block reductions for updates of at least 256 B. The paired path computes `r²` once per update and uses the existing fixed context page. Polynomial-oracle tests cover extreme accumulators, mixed keys, partial secretbox blocks and tag carries. In independent 15 × 85 ms pairs after 950 ms warmup, qualified public-call medians ranged 1.12–1.25× at 64 B, 1.19–1.31× at 256 B, 1.30–1.38× at 4 KiB and 1.30–1.38× at 64 KiB across Node 22, Chromium 159 and Firefox 159. Only rows passing host-load, placement and spread gates contribute. Wasm Poly1305 remains unchanged. |
| Secretbox authenticator erasure | Retained. Clear the consumed key, accumulator and tag with an existing-module Wasm export or aligned JS word stores after copying/checking the tag. Repeated stable Chromium 64-byte calls improve about 3–4% in JS and 6–7% in Wasm. Larger cases mostly include parity. Salsa grows to 4007 bytes. Runtime tests inspect erasure after encryption, successful decryption and authentication failure; rebuild matching wrappers and binaries. General word-clearing rewrites across all wrappers regress some calls and are excluded. |
| Further AES wrapping and stream-kernel alternatives | Not retained. Fusing wrap traversal into AES rounds improves wrapping but slows some CBC/CCM controls. Dedicated wrapping exceeds the cap; dedicated unwrap fits at 4093 bytes but loses roughly 11–15% in stable Chromium cases. Native private shifts and direct unwrap output do not establish repeatable gains. JS first-column caching slows bulk ChaCha about 2%; Salsa and its SIMD cache show no compelling repeated gain. A balanced SIMD GHASH XOR tree compiles to identical bytes. |
| Dedicated JS CTR first-round cache | Not retained. Correctness passes for every counter width and AES key length. Repeated stable Chromium bulk pairs improve CTR about 9–13%, GCM about 6–9% and CCM about 3–4%; Node also improves. WebKit GCM shows extreme compilation/warmup swings and later slower samples on a busy host, including with dispatch moved outside the integer core. The busy runs are inconclusive under the host-load policy. A later idle-qualified WebKit repeat with longer warmup confirms a 4–5% GCM regression. Preserve the existing implementation pending a version that avoids that tradeoff. |
| Backward native copies for forward-overlapping output | Retained in the shared transfer helper. Bounded 64 KiB views replace the large byte memmove used when authenticated ciphertext overlaps its destination. Two idle-qualified Chromium runs improve 1 MiB Wasm ChaCha/secretbox decryption about 77–81%. Several intervening runs miss the idle gate and remain diagnostic. Native `set` handles each overlapping window; processing windows backward preserves earlier input. Runtime checks exercise large forward overlaps while rejecting new data buffers and views larger than one page. |
| Follow-up validation and V8 diagnostics | Final Node, Chromium and WebKit correctness suites pass, including SubtleCrypto where supported; ES5, types, fixed-memory, erasure and binary audits pass. Focused post-warmup CPU/JIT/native traces retain fast shared context maps without recurring cipher deoptimization. Separate allocation profiles show the existing bounded output view at roughly 96 bytes per uneven-length secretbox call; no new data buffers are permitted. An idle-qualified final Chromium ChaCha SIMD matrix passes every 20% lower-bound gate at 4 KiB/1 MiB in both directions. Most fresh noble/awasm reference runs and the final combined overlap matrix miss the host-idle gate and remain diagnostic; retention rests on the isolated qualifying pairs. No universal reference lead is established. |
| Further radix-2^32 Poly1305 scheduling | Not retained. Sequential product evaluation, parallel carry preparation and interleaved products compile identically. Delaying bounded top-limb products slightly slows measured AEAD calls. A countdown loop saves about 300 bytes without a throughput gain; precomputed folded key terms fit after disabling duplicate key-setup inlining but do not establish a gain. Polynomial and API checks pass. |
| Fused CCM payload loop | Rejected after correctness and audit checks. The one-page Wasm module fit at 3,188 bytes and passed 1,219 CCM vectors plus 36,642 API assertions. Four reversed-order public-call comparisons measured 0.65–0.79× the existing split AES/CTR context for AES-256 at 4 KiB and 64 KiB. |
| Salsa SIMD round-loop unrolling disabled | Not retained. The module shrank from 3,294 to 2,430 bytes, but complete Salsa calls measured 0.958–0.963× the current SIMD build. XSalsa/secretbox rows were host-noisy and showed no candidate win. |
| Skip redundant AES-CTR input loads in handwritten JS | Not retained. Correctness passed across the AES suite. Matched public-call pairs in Node and Chromium ranged from 0.959× to 1.011× candidate/current, with all confidence intervals crossing parity. |
| AES SIMD compiler optimization levels | Not retained. `tools/build.py --opt=-Oz` and `--opt=-Os` were compared with the current `-O3` build using warmed AES-256 CTR and GCM encrypt calls at 4 KiB and 64 KiB, with key setup outside timing. `-Oz` used 21 × 100 ms paired samples and a reversed-order repeat. Candidate/current medians ranged from 0.939× to 1.312×, but the lone 1.312× GCM result had 26.6% relative IQR and reversed to 0.987×; the other comparisons stayed near parity or below it. The `-Os` 15 × 80 ms probe was noisy and showed no consistent win. The 2,751-byte CTR SIMD module and 4,062-byte AES-GCM SIMD module remain built with the current settings. |
| AES SIMD ShiftRows using `i8x16.shuffle` | Not retained. The candidate changed the CTR SIMD and standalone AES-CTR SIMD kernels while preserving swizzle in AES-GCM SIMD. The full SIMD build passed the structural and 4 KiB module-size gates, including 2,875-byte CTR SIMD, 4,035-byte standalone AES-CTR SIMD and 4,062-byte AES-GCM SIMD. AES comparisons passed Node crypto/SubtleCrypto checks and exercised CTR/GCM encrypt/decrypt for 128-, 192- and 256-bit keys at 4 KiB and 64 KiB. Two Node processes used 15 × 80 ms adjacent pairs after 400 ms warmup, with the second reversing order. Of 48 public-call comparisons, 40 passed the spread gate; every stable interval was below parity, with candidate/current medians from 0.777× to 0.907×. The remaining eight were noisy. The repeated slowdown rejects the shuffle candidate. |
| AES chaining masks, cached endpoint keys and transposed GHASH tables | Not retained. Branch masking slightly slows bulk CBC/CCM. Keeping first/last round keys in locals and transposing the existing 64 KiB GHASH table produce mostly parity; key-length specialization exceeds the module cap. All fitting candidates pass the AES and mode suites. |
| ChaCha padding and AEAD finalization in Wasm | Not retained. Helpers fit at 3908–3957 bytes and pass correctness, but isolated longer-warmup repeats reduce earlier apparent gains to mostly parity or small losses. Keep the existing framing. |
| Secretbox initial-key transfer and clearing in Wasm | Retained in the existing Salsa module, now 3982 bytes. Transfer the first 32 stream bytes, erase their scratch and initialize Poly1305 in one helper; keep key setup out of line to avoid duplication. Two fresh stable Chromium repeats improve 64-byte Wasm encryption about 5–6%; WebKit improves about 5%. Decryption and larger controls include parity. Tests inspect both consumed authenticator state and initial key scratch. Rebuild matching wrappers and binaries. |
| Context lifecycle measurements | Added a separate Node/browser harness for setup, first operation and destruction across every context factory. It checks independent ciphertext oracles and keeps a bounded batch of contexts alive. Initial runs miss the host-idle gate and remain diagnostic; they identify full-page erasure as a lifecycle candidate. Warm compilation caches and garbage collection are included explicitly; these measurements do not describe cold startup. |
| Full-context erasure | Retained optional native typed-array `fill`, with an ES5 word-store fallback, in every context's `destroy()`. Two idle-qualified Chromium runs improve isolated Wasm AES/XSalsa destruction about 20–52×. These repeatedly erase already-zero warm memory; complete create/operate/destroy gains vary with allocation and GC, and imply no cipher-throughput gain. Runtime checks reject new buffers and verify complete page erasure and repeated destruction with native fill disabled. |
| JS CTR cache with a restricted fast path | Not retained. A valid asm.js path handles large calls without low-word carry, retaining the original path for narrow counters and carry boundaries. Correctness passes, and Chromium cases improve, but isolated idle-qualified WebKit 4 KiB GCM decryption regresses about 9%. An 8 KiB cutoff removes that code path from small calls; larger WebKit and Chromium repeats remain noisy or near parity and do not establish repeatable gains. Dispatch outside the integer core does not settle the tradeoff. |
| Final validation of the five-experiment phase | Node, Chromium and WebKit correctness, ES5/types, memory/erasure and all binary audits pass; the largest module is 3982 bytes. V8 traces retain fast shared context maps and monomorphic helper access without sampled cipher deoptimization. Native code preserves the key-scratch clearing stores; separate allocation sampling still finds roughly 96 bytes per uneven-length call in the existing bounded output view. Fresh noble, awasm and SIMD/scalar comparisons miss the host-idle gate and remain diagnostic, including favorable timing ratios. Retention rests on the isolated qualifying pairs above; SIMD binaries are unchanged. |
| Binaryen size optimization for the three AES SIMD modules | Retained `-Os` after comparing minimal, O1, O2, Os and Oz passes. Before kernel changes, it saves 454 bytes in CTR, 760 in forward AES and 586 in inverse AES; optimized V8 loop instruction lengths match O3. Paired public calls are mostly at parity. The recovered space enables XTS fusion without another module. |
| Combined inverse-affine and Boolean S-box linear maps | Retained. Each input/output map uses 35 XORs around the unchanged nonlinear core. Symbolic linear-map checks and the full AES/mode vectors pass. Isolated stable Chromium CBC decryption repeats improve roughly 4–7%; integration is checked against XTS and every AES key length. |
| XTS whitening in existing AES SIMD modules | Retained forward whitening at loads/stores (3105 bytes) and final inverse whitening (3814 bytes), with scalar tails and ciphertext stealing. Repeated Chromium 4 KiB forward calls improve roughly 7–11%; final inverse whitening adds about 2–4% over the simplified inverse core. Full inverse whitening exceeds the cap. The shared inverse module costs some CBC controls about 1%, with one 4 KiB repeat losing about 4%; combined CBC decryption remains about 4–6% faster than the starting build. Two isolated 1 MiB AES-128 repeats recover roughly 10% encryption/8% decryption gains after a slow combined-matrix result; preserve that failed run. |
| GCM encryption with fused CTR and GHASH | Not retained. Calling the existing hash update per batch slows tested encryption. An inlined accumulator fits at 3297 bytes and passes correctness, but longer warmed repeats remain near parity. Authentication-before-plaintext behavior is preserved. |
| Explicit reuse of compiled Wasm modules | Retained as synchronous `prepareModules`. Contexts retain independent memory, key expansion and erasure. Two warmed Chromium repeats improve stable create/operate/destroy cases roughly 1.7–2.6× for one or sixteen 64-byte operations per context. One-time preparation is excluded; this is not a bulk-throughput or cold-start claim. One repeated XTS lifecycle case remains noisy. |
| Four-block Poly1305 SIMD with powers of the key | Not retained. A 2923-byte module with five 26-bit limbs, four lanes and widened products passes 9678 independent polynomial checks and the stream-cipher API suites. Complete ChaCha/secretbox calls are generally slower, failing the 20% gate for another SIMD module. |
| AES-KW/KWP initialization constants and padding in Wasm | Retained in the existing AES module, now 3864 bytes. Two stable Chromium comparisons show parity or small improvements at 32 bytes/4 KiB. Keep the constants with the Wasm operation under the size cap; the JavaScript fallback retains its own initialization. |
| Unwrap integrity constants in the existing inverse module | Not retained. A separate helper fits at 3747 bytes and is mostly at parity, but introduces a small repeated 64-byte GCM encryption loss. Fusing validation into the semiblock function also fits and passes correctness after preserving the JS core's different return contract, but two valid repeats slow 4 KiB unwrapping about 1–2%. Keep the faster existing unwrap path. |
| Final structural-phase validation and comparisons | Node, Chromium and WebKit correctness, scalar-only builds, ES5/types, fixed memory, erasure and final binary audits pass. The largest module remains 3982 bytes; aggregate Wasm shrinks by 724 bytes. V8 CPU/JIT/native traces retain fast shared context maps; separate allocation sampling attributes about 96 bytes per uneven XTS call to its bounded output view. Isolated repeats resolve the anomalous bulk XTS, small GCM and AES-256 CBC SIMD results; all final CBC/XTS SIMD retention cases pass. WebKit XTS/CBC decryption improves; CBC encryption repeats near parity. Fresh stable CBC results favor this implementation over awasm's prepared-clone adapter, while 4 KiB key wrapping remains near parity with awasm and native OpenSSL XTS remains faster. |

Node gains do not imply browser gains. Ordinary ES5 execution remains supported
when asm.js optimization is unavailable. Some benchmark cases were noisy and do
not support a performance claim. Relative speed still depends on algorithm,
backend, engine and input size; no universal reference-library win is claimed. See the
[reference guide](README.md) for upstream sources and benchmark setup policies.
The final Node/Chromium matrix covers both directions at 4 KiB and 1 MiB, plus
32-byte/4 KiB key wrapping. Bulk browser CTR/GCM Wasm beats awasm in stable
samples; CBC and key wrapping include parity cases. With temporary input views,
bulk SIMD streams exceed awasm in stable samples; scalar stream builds still
trail the same SIMD reference. Some independent repeats remain noisy. Benchmark
SIMD separately from its mandatory scalar fallback. Longer sampling cannot fix
a loaded or stalled browser host. Preserve unsuccessful runs rather than
selecting only favorable reports.

The [audited scalar awasm rebuild](README.md) isolates a different comparison.
In the initial copy-free tests at 4 KiB and just under 64 KiB, scalar ChaCha
rounds led the scalar reference in Node, Chromium and WebKit. The initial Salsa
rounds led in V8 but trailed by about 1–2% in WebKit. With the smaller Salsa
core, both WebKit bulk repeats measured at parity. At 4 KiB one was noisy
and the other was stable at parity.
In complete Chromium calls the same scalar XSalsa core measured about 1.16× the
rebuilt scalar reference on 1 MiB raw data, versus 0.55× shipped awasm with
SIMD. Distinguish kernel and public results, and one-shot setup from a prepared
clone, especially for GCM. SIMD is also engine-dependent: in a stable WebKit
run, 1 MiB AES-CTR with SIMD reached 0.91–0.93× the project's scalar throughput.

Salsa/XSalsa and secretbox correctness includes independent permutation and
integer-polynomial oracles. The optional Salsa accelerator satisfies the
retention rule in repeated bulk stream and AEAD cases; this does not establish
wins over every reference or message size. Key wrapping remains near parity in
some browser comparisons. Native OpenSSL AES/CCM/XTS and native libsodium streams
are substantially faster in bulk complete-call workloads. Favorable Node
ChaCha comparisons include context/output allocation; libsodium's reused-output
adapter exposes a larger native advantage. These are public API measurements,
not isolated kernel timings; reports record the adapter policy and native version.

The first post-release round tested thirteen candidates against the unchanged
0.1.0 sources on x86-64. None was retained. Other host workloads invalidated
screening timings, and repeated attempts could not obtain the required quiet
confirmation runs. Favorable ratios below identify experiments to repeat, not
established gains. The release's WebKit CTR SIMD/scalar diagnostic still included
slower SIMD samples; it does not justify a dispatch change by itself.
Raw ChaCha comparisons at 4 KiB, 64 KiB and 1 MiB used both ordinary awasm
calls and prepared clones in Node, Chromium and WebKit. Host activity and clone
allocation variance keep these results diagnostic; they do not establish a new
reference lead or a kernel bottleneck.

| Candidate | Post-release decision |
| --- | --- |
| Immediate ShiftRows shuffle instead of the retained reusable mask | Not retained. Adds 124 bytes to each forward SIMD module; diagnostic WebKit calls remain near parity and Chromium calls trend slower. |
| Reusable MixColumns masks in forward and inverse SIMD AES | Deferred. Saves 220 bytes each in CTR/forward AES and 348 in inverse AES. Chromium screening favors several CTR/GCM/CBC cases by roughly 20%; WebKit mostly measures near parity. A bulk XTS decryption slowdown remains unresolved because isolated confirmation attempts missed the idle gate. Repeat forward and inverse changes separately, including XTS and all key lengths. |
| Two- or three-round scalar AES loops and incrementing wrapping counters | Not retained. The AES module falls to 2822 or 3386 bytes; wrapping counters save 11 forward/13 inverse bytes. CBC, CCM and KW/KWP screening does not establish a repeatable general throughput gain. |
| ChaCha scalar batch tails, two-double-round SIMD unrolling, interleaved quarter rounds and volatile key reloads | Not retained. Interleaving compiles to identical Wasm. Other variants fit at 3311–3913 bytes but show parity, regression signals or noisy results across raw and authenticated public calls. Removing the invariant-column cache to accommodate wider unrolling does not establish a better implementation. |
| Two-round CTR caching in scalar Wasm and handwritten JS | Deferred. Cache first/second-round terms while the high 120 counter bits stay fixed, refreshing at byte carries. The Wasm candidate saves 250 bytes and trends faster in both browsers. Nested and flat JS loops pass correctness, but WebKit bulk/warmup behavior varies substantially; isolated longer-warmup results are insufficient for retention. Recheck small calls, counter boundaries, GCM/CCM and all key lengths before accepting either path. |

All fitting candidates passed their applicable Node correctness checks. A combined
AES candidate also passed Node, Chromium and WebKit correctness, 30 seconds of
differential fuzzing, ES5/package/type checks, fixed-memory/erasure checks and final
binary audits; its largest module remained 3982 bytes. These checks establish
correctness, not performance. Experimental sources, patches and raw measurements
remain in scratch; that round left production sources and dispatch unchanged.

Follow-up profiling retained a signed `Int32Array` view inside the handwritten
AES integer core. In the tested WebKit build, two fixed runs of 8768 GCM
operations on empty messages caused 3105 and 1504 AES overflow exits, plus
GHASH exits, with the original unsigned view. The signed view eliminated these
core exits in both runs. It also eliminated repeated exits in the deferred CTR
cache variants. Node 22 generated identical optimized AES instructions for
both views. This change addresses reproducible JIT instability; host activity
still prevents a throughput claim. Runtime allocation checks now include signed
views, and the bulk counter-carry checks also exercise JavaScript.

Execution counts and native-code inspection narrowed the remaining experiments:

| Observation | Implication |
| --- | --- |
| Reusable SIMD masks reduce Node/V8's static CTR round-loop instructions from 315 to 278 and inverse AES from 424 to 378, with four extra native stack operands in each loop. WebKit already lowers the original inverse permutations to single byte shuffles. | Continue separate forward/inverse trials; instruction counts do not imply a portable throughput gain. Native register spills are distinct from forbidden Wasm linear-memory stack accesses. |
| Baseline and inverse-mask XTS use identical export calls and batch sizes. CBC and XTS also execute the same number of changed inverse permutations at 1 MiB. Fresh V8 traces show no wrapper deoptimization. | Extra calls do not explain the earlier XTS slowdown. Isolated timing retries did not reproduce it consistently, but host activity still prevents resolution. |
| Two-round scalar CTR caching removes 7–10% of executed Wasm loads at 1 MiB across AES key sizes, while increasing branch counts. A 16-byte call needs one extra load. | Preserve the candidate for complete-operation comparisons, including small inputs. |
| ChaCha two-double-round unrolling executes more vector arithmetic after losing the invariant-column cache. Volatile key reloads add memory loads. Advancing the KW wrapping counter saves only six integer operations per wrap in the tested build. | Keep these changes out of production; the counts provide little support for the earlier favorable timing samples. |

Counted public operations were checked against Node ciphertexts. Instrumented
Wasm binaries were diagnostic artifacts only. Timing retries retained host logs:
some passed the initial idle gate, then became busy during measurement. They
remain inconclusive even when paired confidence intervals look favorable.
The retained signed view passed Node, Chromium and WebKit correctness checks,
ES5/package/type checks, fixed-memory/erasure checks and differential fuzzing.
All eleven rebuilt Wasm binaries match the released baseline byte for byte.

The subsequent Wasm trials used `86a427f` as their baseline. The three candidate
changes are preserved at `3885b18` on `experiments/aes-wasm-masks-and-ctr-cache`;
none had been adopted on `main` at that checkpoint. On the tested Linux host, child processes could reset
CPU affinity. Later comparisons set and rechecked affinity throughout the
benchmark process tree. A subsequent busy-loop probe found that this Linux host
could report the requested mask without executing on the selected CPU. Those
checks do not establish CPU placement; core-specific load qualification remains
provisional, including runs previously described as explicitly pinned.

| Candidate | Follow-up decision |
| --- | --- |
| Forward SIMD masks | Deferred. Isolated Node GCM cases pass the load and spread checks with 17–20% gains. Complete CTR/XTS and browser confirmation runs still encounter host interference. |
| Inverse SIMD masks | Deferred pending the remaining controls. Two native Windows Node 22 repeats with verified affinity and quiet measurement windows improve AES-256 CBC decryption by 24–26% and XTS by about 23% at 4 KiB and 1 MiB. Applicable AES-128/192 cases improve 21–24%; a separate quiet retry confirms about 24% for 4 KiB AES-128 CBC. Quiet small-call controls stay close to parity below SIMD dispatch and improve near its cutoff. Some small-call repeats still encounter host activity. Chromium screening improves; WebKit diagnostics remain near parity, with browser confirmation incomplete. |
| Scalar two-round CTR cache | Deferred. Some isolated Chromium/WebKit bulk cases pass the load and spread checks with 7–10% gains. The 16-byte AES-256 control and remaining key-length comparisons remain inconclusive. |

The combined candidate passes Node, Chromium and WebKit correctness, fixed-memory
and erasure checks, 32,413 differential fuzz checks, ES5 validation, package/CSP
checks and all three TypeScript resolution modes. Rebuilding the checkpoint
reproduces all eleven tested binaries exactly. Total Wasm falls from 36,780 to
35,742 bytes; the largest module remains 3982 bytes. Three final scheduling
attempts never met the existing idle limits. Small-call controls, combined
performance and fresh reference comparisons therefore remain unqualified;
these trials establish no repeatable production gain or new reference lead.

Four follow-on experiments used `3885b18` as their baseline. The three source
changes are preserved at `2d8840f` on `experiments/aes-wasm-follow-on`;
none is adopted on `main`.

| Candidate | Follow-on decision |
| --- | --- |
| Complete inverse SIMD XTS whitening | Deferred. Fusing input whitening removes the separate scalar pass and fits in 3889 bytes. Wasm export calls for 1 MiB fall from 41 to 21, with about 18% fewer Wasm loads and 78% fewer stores. Public-operation screening suggests roughly 4–8% gains in Node, 4–5% in Chromium and near parity in WebKit, but quiet confirmation runs for all affected operations remain missing. Keep the shared CBC controls in any repeat. |
| SIMD CTR counter-bitplane cache | Not retained. The module grows from 2742 to 2844 bytes. A fully quiet Node comparison improves CTR/GCM only about 1–2%; Chromium screening is near parity. Fewer executed vector operations come with more integer work and native stack operands. The measured benefit does not justify the added state and code. |
| AES key-schedule position counter | Deferred. A compact build removes integer division and grows AES from 3864 to 3870 bytes, while keeping V8's instruction count close to the original. Small-call controls that reuse expanded keys show no repeatable gain; they do not measure key expansion. Native create/operate/destroy comparisons with prepared modules are noisy under host interference and establish no gain. |
| Boolean S-box assignment scheduling | Closed. Reordering independent assignments passes all 256 symbolic input checks, but the compiler emits byte-identical binaries. It provides no implementation change to retain. |

The combined checkpoint passes Node, Chromium and WebKit correctness,
fixed-memory/erasure checks, differential fuzzing, ES5/package/CSP checks and all
three TypeScript resolution modes. A fresh rebuild passes another 43,188 fuzz
checks and all binary audits: eleven modules total 36,273
bytes, with the largest at 3982 bytes. Renewed scheduling attempts still encounter
host interference. These results validate the experimental implementation;
they do not establish combined throughput or a new reference-library lead.

The native Windows retry uses the same Node version and Wasm binaries. A busy-loop
probe saturates the requested CPU, and Windows affinity remains checked during
each run. Accepted measurement windows keep total CPU activity at most 25% and
the sibling at most 20%; loaded cases remain diagnostic. This confirms the
inverse-mask gain in Node without establishing browser portability. Later
retries encountered host activity and did not change production sources.

GHASH setup experiments are preserved at `5813ff9` on
`experiments/ghash-key-setup`, based on `ee90f95`. They change table generation
within the existing scalar module; the hashing function, other modules and
memory limits remain unchanged.

| Candidate | Setup investigation |
| --- | --- |
| Keep each GHASH basis value in locals and shift in the table's stored byte order | Deferred. Locals remove 7904 executed Wasm loads per key and reduce the module from 1326 to 1318 bytes. Avoiding repeated byte swaps reduces it further to 1043 bytes; optimized V8 key-setup code falls from 1280 to 836 bytes. The hashing function is identical. Complete create/encrypt/destroy samples become busy and noisy; a retry misses the idle gate. No lifecycle or bulk-throughput gain is established. |
| Generate basis entries first, then fill adjacent table ranges | Deferred. The first build is 1883 bytes; keeping both setup loops compact reduces it to 1092 bytes. Both produce identical tables and pass the AES suite. Lifecycle attempts miss the idle gate, so adjacent stores do not yet justify this alternative. |

All four variants pass final binary audits and match complete baseline tables
for every individual key bit, zero/all-one keys and 256 random keys. The
1043-byte candidate passes 13,568 Node/SubtleCrypto AES comparisons, both browser
correctness suites, fixed-memory/erasure checks, ES5/package/CSP checks and all
three TypeScript modes. Separate native Node profiles attribute about 15% of
sampled create/encrypt/destroy time to GHASH setup; instantiation, allocation,
erasure and garbage collection account for much more. Profiling does not
establish a speed gain. That checkpoint left production Wasm unchanged.

### Final decisions for the AES checkpoints

These decisions supersede the deferrals above. The comparisons use complete
public calls with the same key, input and capacity on each side. Native Node
and browser repeats restrict the benchmark process tree to one logical CPU.
A busy-loop probe checks placement; only stable pairs from quiet measurement
windows count toward the figures below.

| Change | Decision |
| --- | --- |
| Forward and inverse MixColumns masks | Retain in the existing SIMD modules. CTR SIMD and forward XTS each save 220 bytes; inverse AES saves 348. At 4 KiB, AES-256 GCM encryption improved 17% and CBC decryption 23% in Chromium. Native Node repeated the inverse gain, including 22–23% for 1 MiB XTS decryption. WebKit's 4 KiB GCM and CBC results were near parity. |
| Scalar CTR | Retain the two-round cache. The module falls from 3224 to 2974 bytes. AES-256 CTR at 4 KiB improved 7% in Node and WebKit and 8% in Chromium with SIMD disabled. The cache refreshes when the final counter byte carries; it needs no additional memory. |
| GHASH key setup | Retain the 1043-byte implementation for size (previously 1326). It computes the basis in the table's byte order and keeps it in locals. The hash loop and its 64 KiB table are unchanged. The other setup variants produce the same table in 1092–1883 bytes, and the lifecycle comparisons do not establish a repeatable setup advantage. |
| Full inverse XTS whitening | Keep the existing input whitening pass. Fusing it into the masked inverse module costs 423 bytes (3466 to 3889); the measured increment over masks alone was about 1% at 4 KiB and 4% at 1 MiB in Chromium, and 1% at 4 KiB in WebKit. That return does not justify the extra code in the shared CBC/XTS module. |
| Key-schedule position counter | Keep the smaller AES module. Removing division adds six bytes and does not establish a repeatable improvement in create/encrypt/destroy calls with prepared modules. |
| JavaScript CTR cache | Keep the existing fallback. The grouped and flat loops (`960b5eb`, `1736a9f`) improved individual quiet bulk cases: WebKit AES-256 GCM decryption at 4 KiB gained 14.5% and 13.2%, respectively. Short-call controls did not settle the tradeoff. Moving the check inside the integer entry (`763e24b`) also passes correctness but adds 427 gzip bytes to the AES-JS consumer bundle. Its fresh complete-call comparisons did not establish a repeatable gain under the load and spread limits. |

Five Wasm binaries match the individually tested changes byte for byte; the
other six match the starting build. Total Wasm falls from 36,780 to 35,459
bytes, with the largest module still 3982 bytes. The combined build passes the
binary, memory and erasure audits, Node/SubtleCrypto and browser suites,
differential fuzzing, and the installed-package, CSP and TypeScript checks.
The reference comparisons verify output against Node; loaded runs do not
establish a new lead over noble-ciphers or awasm-noble.

### AES follow-up experiments

Each candidate was compared separately with `b7d8b15`. The six runtime
prototypes are preserved on `experiments/aes-post-pass-candidates` at `7a41759`. Measurements
use 15 adjacent, alternating pairs in native Node, Chromium and WebKit. The
timing figures below passed the placement, host-load and spread checks.

| Candidate | Decision and evidence |
| --- | --- |
| Group scalar CTR at the next counter-byte carry or narrower field wrap | Keep for size and short calls. Computing the fixed round terms once per group reduces `ctr.wasm` from 2974 to 2544 bytes. Repeated 16-byte AES-256 calls improved in Node and WebKit; 4 KiB was close to parity. One quiet Chromium run at 1 MiB with AES-128 was 11% slower (0.89×, 95% interval 0.88–0.96×). Retries did not meet the load and spread limits, so that bulk regression remains a risk. |
| Create only reachable output views | Keep. At capacity 64, setup removes 13 unused 4 KiB views per AES context and 15 per ChaCha or Salsa context. These views shared a buffer; the number of memory pages is unchanged. |
| Keep the forward tweak key active after XTS decryption | Keep. Three consecutive AES-256-XTS decryptions copied 480 bytes of schedule per call before; now they copy 240, 0 and 0. Repeated 16-byte decryptions improved 7.7–8.9% in Node and 2.8–4.3% in WebKit. At 512 bytes the difference was small. |
| Skip the external CBC overlap copy when the plaintext fits one window | Keep. A destination one byte ahead no longer requires moving 53,248 input bytes before encryption. At 53,249 bytes the copy still protects unread plaintext. The 4 KiB timings did not establish a throughput gain. |
| Split SIMD CTR calls around a counter wrap | Reject. For 4 KiB with an 8-bit field starting at 0x80, splitting improved throughput to 1.97× in Node and 2.28× in Chromium, but reduced it to 0.82× and 0.83× in two WebKit runs. Keep the scalar fallback for crossing chunks. |
| Cache the JavaScript GHASH basis in locals | Reject. All 386 complete tables matched Wasm and indexed table reads in the source fell from 31,616 to 15,808 per key. Isolated table generation was 27% faster in one Chromium run, but creating a context, encrypting 16 bytes and destroying it did not show a repeatable gain. The bulk hashing loop is unchanged. |

The benchmark correction is retained: bootstrap resampling now uses the full
random word. With power-of-two pair counts the previous low-bit index could
return the same median on every resample. Regression tests cover 16, 32 and 64
pairs. Rechecking the eight qualifying comparisons from the previous pass did
not change any decision at 1.0× or 1.2×. The browser AES runner now honors and
records the same warmup override as Node.

The retained build totals 35,029 Wasm bytes across eleven modules. Ten binaries
are unchanged, and the largest remains 3982 bytes. Both build configurations
passed the binary audit. Node, SubtleCrypto, Chromium and WebKit correctness
checks passed, as did 42,762 differential fuzz checks and the installed-package,
CSP, tree-shaking and TypeScript checks. At 4 KiB, all 18 CTR/CBC/GCM
encryption pairs against noble-ciphers 2.4.0 (JS) and awasm-noble 0.1.4 (Wasm)
verified the expected output. None met the load and spread limits for a
reference-library speed claim.

### Chromium scalar CTR retest (2026-12-10)

Chromium 159 on Windows ran the current JavaScript wrapper with SIMD
disabled. Only `ctr.wasm` changed between the two audited builds: 2974 bytes
before grouping (`5eb44df`) and 2544 bytes after (`de8dae0`). Both versions
matched the Node ciphertext before and after timing. Each process warmed each
version for 1550 ms, then alternated 15 adjacent pairs of at least 100 ms per
side. The second process reversed the starting order.

At 1 MiB with AES-128, the two scheduled current/previous throughput estimates
were 0.94× and 1.01×. The focused repeats measured 1.02× and 0.98×. The 16-byte
and 4 KiB controls covered both AES-128 and AES-256 in two independent
processes. None of the bulk runs met the placement, load and spread requirements
together. Keep the 2544-byte module. The earlier 0.89× observation remains an
unconfirmed risk.

### AES-GCM with a fresh key (2026-12-10)

Two independent Windows Node 22 CPU profiles per backend sampled a warmed
process creating an AES-256 context, encrypting one 4 KiB message and destroying
the context. Wasm reused compiled modules. The percentages below are shares of
sampled time by call stack; GC has its own category. The remaining samples were
outside these phases.

| Backend | Create | Encrypt | Destroy | GC |
| --- | ---: | ---: | ---: | ---: |
| JS | 52–55% | 30–32% | 1% | 10–12% |
| Wasm | 45–46% | 10–12% | 8% | 30–35% |

JS GHASH table setup accounted for 12–13% of the full lifetime. Wasm memory
and instance construction together accounted for 25–27%. For short-lived keys,
these profiles point to backend creation and allocation as better targets than
the bulk encryption loop. Keep the current runtime: the
[fresh-key comparisons](../docs/performance.md#fresh-aes-256-gcm-keys) did not
establish a break-even count against noble, awasm or Node/OpenSSL.

### AES-GCM offsets and borrowed packet storage (2026-12-10)

Keep the caller-owned output API. The prototype on
`experiments/aes-packet-io` (measured at `58c6e9d`) compared complete
AES-256-GCM encryptions at 64, 1500, 4096 and 53,248 bytes with a 12-byte
nonce and 32 bytes of AAD. At 4 KiB the current API constructed no views
during the call with cached caller views;
at 1500 bytes it constructed one. Both copied the payload in and out.
Passing external arrays, byte offsets and length removed two caller subarrays
but still needed one input view at 4 KiB for a native bulk copy. Indexed
copies avoided that view and still moved the same bytes.

Borrowing the output removed the copy back when the consumer read it before
the next call. Retaining it required copying the ciphertext and tag to
independent storage. A producer that wrote directly into the workspace avoided
both payload copies. The prototype only exposed a view when the caller supplied
the entire context memory. Anyone receiving that view could read or modify
key and authentication state through its backing buffer.

At 4 KiB, borrowed output delivered 0.934× and 1.022× the throughput of
ordinary output in Node Wasm, and 1.005× and 0.980× in Chromium Wasm.
Producing directly in the workspace measured 1.071× and 1.019× in Node and
1.017× and 1.033× in Chromium, including the producer in both timings.
Reducing ordinary context capacity from 64 KiB to 4 KiB removed 12 setup
views on both backends without changing page count; throughput for Wasm
creation, one encryption and destruction measured 0.995× and 1.005×.
Of 112 paired series across 56 comparisons, 36 met the spread limits; none
stayed within both CPU-load limits throughout measurement. These estimates do
not establish a speed gain or identify view allocation as the setup bottleneck.

### Where AES-256-GCM spends CPU time (2026-12-10)

Two independent Windows Node 22 profiles per case sampled public
encryption for five seconds after warmup. Each reused the key, input and
output, with a distinct 12-byte nonce and 32 bytes of AAD. Percentages are
exclusive shares of the whole sampled loop. AES includes the counter and
tag-mask kernels; GHASH authenticates the AAD, ciphertext and lengths.

| Backend | Payload | AES | GHASH | Input/output helpers | GC |
| --- | ---: | ---: | ---: | ---: | ---: |
| JS | 64 B | 56–59% | 22–24% | 6.8–8.0% | <0.1% |
| JS | 1500 B | 74–75% | 22–23% | 1.0% | <0.1% |
| JS | 4 KiB | 76% | 22–23% | 0.5–0.6% | No samples |
| Wasm | 64 B | 54–55% | 9–10% | 12.8–14.6% | <0.1% |
| Wasm | 1500 B | 74% | 18% | 2.5–2.6% | 0.15–0.22% |
| Wasm | 4 KiB | 73–77% | 18–23% | 1.9–2.0% | No samples |

Ranges are the two repeat estimates. The JS fallback spends its compute time
in `run` and `hash`; the Wasm backend uses `ctr-simd.r`, scalar `ctr.r` and
`aes.r` for AES, and `ctr-simd.u` for GHASH. The transfer column covers
`load` and `copy`, including their checks; the sampler cannot isolate native
memcpy from inlined caller work. The remaining time includes GCM framing,
dispatch and the harness. At 64 B the GCM and backend wrappers alone accounted
for about 10% on JS and 20% on Wasm.

Separate heap profiles at 1500 B attributed about 95 bytes per call to the
temporary output view on either backend. At 4 KiB the encryption path had
no sampled heap allocation on JS and less than 0.03 byte per call on Wasm;
the constructor audit found no new views or backing buffers in either case.

For the fresh-key profiles above, Wasm instance construction took 16% of
sampled time, memory construction 8–11%, GC 30–35%, and wiping both pages
at destruction about 8%. In JS, the backend factory alone took 30–31%; 65–66%
of its source-line hits landed on the 128 KiB buffer constructor and 28–29%
on integer-core initialization. These line counts are unweighted hits within
one function, not additional shares of the whole profile. GC samples do not
identify which allocation triggered collection.

### Supplying exact Wasm instances for fresh keys (2026-12-10)

With prepared modules, opening a SIMD AES-GCM key still constructs six Wasm
instances and a 128 KiB memory. Supplying the application's instances eliminates
all seven constructions. The context still clears the workspace, initializes the
key, builds the GHASH table and erases both pages on destruction. The ordinary
retained-key encryption loop is unchanged.

For a fresh AES-256-GCM key and one 4 KiB encryption, reusing the instances
measured 5.94× [5.90–6.00] and 5.76× [5.54–6.17] the throughput of creating
instances from prepared modules. At eight encryptions per key the shorter runs
measured 2.13× and 2.27×. These are diagnostic results: none of the 26 series,
including controls and external comparisons, met all load and spread limits.
The longer runs used Windows Node 22, 15 adjacent pairs of at least
250 ms per side, 1 s warmup and opposite starting orders.

Re-exporting the imported memory added nine bytes to each of the eleven Wasm
files. Only the export section changed; the largest file is 3,991 bytes. With
ordinary context creation, swapping just the old and new binaries measured
1.02× and 0.98× for a fresh key and 1.00× in both retained-key runs. The export
lets callers omit the memory argument. Earlier code also checked memory
identity; current code leaves identity and exclusivity to the caller.
[Usage and ownership](../docs/usage.md#caller-owned-wasm-instances) and
[external comparisons](../docs/performance.md#fresh-aes-256-gcm-keys).

### Retired shared-key instance experiment (2026-12-11)

This API was removed. The measurements below describe a historical prototype;
caller-owned instances now require the caller to keep each memory exclusive.

Two retained AES-256-GCM keys used either two exclusive Wasm slots or one
shared slot. A switch restores the incoming key's prepared state, including
the 64 KiB GHASH table. Consecutive calls on the same key skip restoration.
The production switch clears the parts of memory it does not overwrite and
keeps public AES tables across AES calls. No payload window is saved.

| Payload | Key selection | Shared / exclusive throughput, two runs |
| --- | --- | ---: |
| 64 B | One resident key | 0.903×, 0.939× |
| 64 B | Alternate every message | 0.266×, 0.244× |
| 4 KiB | One resident key | 1.008×, 0.979× |
| 4 KiB | Alternate every message | 0.835×, 0.842× |
| 4 KiB | Eight messages per key | 0.974×, 0.951× |

These are diagnostic pairs, not qualified speed claims. The initial version
wiped both pages before restoring the key; at 4 KiB it measured 0.711× and
0.698× when alternating every message. Node 22 on Linux x64 used
15 adjacent pairs at 100 ms per side after 800 ms warmup, with opposite
starting orders in fresh processes. Host activity exceeded the limits.

### One Wasm file per mode and direction (2026-12-11)

We tried statically linking the code needed by each of the 14 operation
families, in both directions. The package keeps four forward AES operations
and raw IETF ChaCha20 XOR that already work with one released file. The
[directional API](../docs/usage.md#one-mode-and-direction) skips unrelated
instances and key schedules. It adds no Wasm files; all eleven binaries are
byte-identical to the previous build.

| Operations | Result |
| --- | --- |
| AES-CBC encryption, KW and KWP wrapping | Use only `aes.wasm`: 3,873 bytes instead of 9,915 for the three required scalar files of the general one-page factory. CBC already makes one payload call per window; wrapping already runs its six rounds in Wasm. The inverse-only prototypes for decryption and unwrapping fit but did not justify another file. |
| AES-XTS | Scalar encryption needs only `aes.wasm`. With SIMD, load only the accelerator for the requested direction. Fitting the tweak and SIMD encrypt path in one file measured 0.42× at 64 B in both Node repeats; decrypt also lost on small data units. |
| AES-CTR | The scalar and SIMD standalone builds fit in 3,241 and 4,015 bytes. Both retained bulk throughput near the split kernels. Short SIMD cases varied by engine; WebKit encryption measured 0.56× and 0.74× at 64 B. Keep the existing counter files and omit inverse AES in either direction. |
| AES-GCM | The 4,056-byte SIMD build folded counter encryption, GHASH and final lengths into a payload-window call. For a 4 KiB encryption with 32 B of AAD, JS-to-Wasm calls fell from seven to three. Throughput ratios were 1.00×/1.00× in Node, 1.02×/1.01× in Chromium and 0.96×/0.95× in WebKit. At 64 B WebKit measured 0.45×/0.47×. Keep the split kernels and skip inverse AES. |
| AES-CCM | Combining the counter and CBC-MAC in one window reduced six calls to five. This scalar build retained 0.89–0.92× of split encryption throughput at 4 KiB across the three engines. Both compact SIMD builds were slower. Keep the existing forward AES and counter kernels. |
| Raw ChaCha20 | The existing 3,961-byte SIMD file handles short inputs and tails. At 64 B it measured 1.16–1.20× in Node, 1.13–1.15× in Chromium and 1.03–1.13× in WebKit; the 4 KiB ratios were 0.98–1.02×. The raw XOR entry can use it alone. |
| Raw XChaCha20; ChaCha20-Poly1305 and XChaCha20-Poly1305 | Subkey derivation or Poly1305 increased the code needed. Compact alternatives fit, but the single-block SIMD permutation delivered only 0.51–0.52× of split raw XChaCha20 throughput and 0.65–0.66× for authenticated encryption at 4 KiB in Node. Four-block variants that fit lost short-message throughput. Keep the general scalar and optional SIMD kernels. |
| Raw Salsa20 and XSalsa20; XSalsa20-Poly1305 (secretbox) | Partial-lane stores, private padded tails and compact linking did not preserve both short and bulk performance. Raw Salsa20 could even use the unchanged SIMD file by rounding the private window to four blocks: 4 KiB encryption was within 1% of split in both repeats in all engines, but at 64 B it measured about 0.80× in Node and 0.48–0.51× in WebKit. Keep the scalar path for short inputs and tails. |

These ratios compare retained-key encryption with the corresponding split
scalar or SIMD build. The experiment checkpoint is `b93aa24` on
`experiments/standalone-mode-kernels`; its `bench/standalone/README.md` has the
commands. The final corpus passed 4,710 fixture groups and 195 separate
export-count comparisons. The 65 candidate/direction combinations produced
390 Node paired series (retained and fresh keys) and 520 retained-key paired
series in Chromium and WebKit. Each workload ran twice in independent processes
with opposite starting orders, after warmup and with outputs checked.
The Linux host did not provide independently verified CPU placement, so the
timings are diagnostic. File sizes, instance requirements and export counts
do not depend on host load.

We also compared the shipped one-file CBC encryptor against the general
factory at 4 KiB. With construction and measurement order both reversed, the
retained-key ratios were 1.05× [0.98–1.15] and 0.96× [0.95–1.01]. For a fresh
key, encryption and destruction on caller-owned instances, they were 1.08×
and 1.06×; on prepared modules the intervals spanned parity. The reason to use
the one-file encryptor is the smaller code and setup requirement, without a
demonstrated change in retained throughput.

The [retained GCM profiles](#where-aes-256-gcm-spends-cpu-time-2026-12-10)
put 73–77% of 4 KiB encryption in AES and 18–23% in GHASH. Switching
between short messages on two live keys changes the bottleneck: an accelerated
shared GCM switch clears 53,824 bytes of scratch and restores 3,008 bytes
of prepared state and the 65,536-byte GHASH table. In two 64 B profiles,
activation and clearing accounted for about 73–74% of all samples; at 4 KiB
their share fell to 21–22%. Consecutive calls on a resident key skip that work.

### Standalone ChaCha and Salsa SIMD (2026-12-12)

All four raw streams can use the released SIMD file for their family without
a scalar Wasm instance. Only IETF ChaCha20 exposes this in the shipped API.
For XChaCha20 and XSalsa20, the existing JS nonce code derives the subkey from
one SIMD stream block. Salsa computes four blocks even when only one is
needed: the XSalsa trial places these in idle payload space to preserve the
master key. Both directions passed 168 fixture groups on prepared modules
and exact instances, plus checks for changing nonces on one key and counter
boundaries. See `262f636` on `experiments/standalone-stream-simd`.

With retained, caller-owned instances, raw XChaCha20 measured 0.96–1.03×
the split implementation at 4 KiB across Node, Chromium and WebKit. A
separate Node run with private instances matched 107 raw vectors and measured
0.89×/0.90× at 64 B and 0.98×/0.98× at 4 KiB. Raw XSalsa20 with the released
SIMD file measured 0.35–0.66× at 64 B and 0.81–0.92× at 4 KiB across the
three engines. Raw Salsa20 without subkey derivation fared better at 4 KiB
(within 1% of split, above).

The released SIMD files do not contain Poly1305. These prototypes included
the authenticator in the same Wasm file. Ratios below are median encryption
throughput relative to split SIMD in two warmed Node runs with opposite
starting orders. Some samples were noisy; the file sizes are exact.

| Authenticated operation | One-file prototype | 64 B | 4 KiB |
| --- | ---: | ---: | ---: |
| ChaCha20-Poly1305 | 3,888 B | 0.83× / 0.86× | 1.02× / 0.98× |
| XChaCha20-Poly1305 | 3,744 B | 0.78× / 0.82× | 0.93× / 0.93× |
| XSalsa20-Poly1305 (secretbox) | 3,847 B | 0.93× / 0.92× | 0.95× / 0.86× |

Two longer secretbox repeats at 4 KiB measured 0.98× and 0.95×. These
diagnostics support the feasibility of one file, not a general speed gain.

### One-block SIMD tail trials (2026-12-12)

I tested one-block SIMD paths and alternate loop layouts for raw ChaCha20,
XChaCha20, Salsa20 and XSalsa20, plus the three authenticated ChaCha/Salsa
modes. Candidates that fit the 4,096-byte cap passed fixture checks and
structural audits; oversized variants were excluded. Two opposite-order
browser runs covered both directions at 64, 255, 257, 4 KiB and 64 KiB + 1.
A pinned native Node pass rechecked representative candidates at 64 B, 4 KiB
and 64 KiB + 1.

The paths often improved 64–255 B calls, especially ChaCha-family calls, but
the 4 KiB and larger comparisons did not consistently stay at parity. Some
bulk medians were below the existing SIMD path, and most confidence intervals
were too wide to distinguish small changes from noise. No candidate met the
no-regression bar across sizes and engines, so the shipped kernels remain
unchanged. The experimental sources and raw samples stay on the RAM disk.

### Focused XChaCha20 short-call remeasurement (2026-12-12)

A longer paired run found a missed result in the one-block path. The
4,065-byte standalone XChaCha20 SIMD candidate passed structural audits and
correctness checks for both directions at 64, 255, 257, 4 KiB and 64 KiB + 1.
Against the shipped backend, pinned native Node measured 1.23× throughput at
64 B and 1.18–1.19× at 255 B. Two Chromium runs pooled to 1.22× at 64 B
(95% intervals 1.20–1.27×); gains fell to about 1.1× at 257 B. At 4 KiB
throughput was near parity or slightly higher. At 64 KiB + 1 the native Node
results were near parity; Chromium's pooled medians were about 0.99×, with
intervals spanning parity.

The repeated short-call gain is retained as an explicit raw XChaCha20 XOR
entry using the existing `chacha-simd.wasm` binary. HChaCha20 derivation and
stream XOR share that module, so the entry needs no scalar module when SIMD is
supported; callers can supply `chacha` as a fallback. Large-call comparisons
remain within noise, and WebKit could not launch because host libraries are
missing, so no broader performance claim is recorded.

### One-file mode reduction follow-up (2026-12-12)

I rebuilt the standalone mode candidates and remeasured them against the
mode-and-direction APIs using only the kernels needed by each baseline. The
single-file candidates have no scalar fallback: SIMD binaries require a SIMD
engine. All selected candidates passed the fixed-memory structural audit;
7,734 public fixture groups and 411 export-count comparisons passed. Timings
use retained keys at 64 B and 4 KiB, with AES scalar candidates also checked
at all three key sizes. Node, Chromium and WebKit were available; the WebKit
correctness suite passed with the supplied runner. A fresh WebKit matrix passed
the idle gate and stayed near parity for CTR and CBC. The original 3,890-byte
one-file GCM module still made separate AES and GHASH calls for each payload
window, so its earlier 1.4% WebKit loss did not test call fusion. The first
fused prototype was compared with split controls built using different
optimization levels, so that result was not a valid no-regression comparison.

| Operation | Current scalar / SIMD module count | One-file candidate | Result |
| --- | ---: | --- | --- |
| AES-CTR | 2 / 3 | Scalar, 3,241 B | Shipped as an exact one-kernel choice for either direction. Node and Chromium stayed near parity at 64 B and 4 KiB for all key sizes; a 256-bit public-API repeat at 64 KiB also stayed at parity. The one-file SIMD build showed a short-encryption loss in Chromium. |
| AES-GCM | 3 / 4 | Scalar, 3,952 B, two pages | Keep the exact one-kernel choice for either direction. It fuses CTR and GHASH per encryption window and fuses single-window ciphertext authentication with decryption in the private buffer. Matched Node, Chromium and WebKit runs stayed within noise or improved at 4 KiB; browser runs improved at 64 B and stayed near parity at 64 KiB. The one-file SIMD build lost roughly 12–20% on 64 B calls. |
| AES-CBC decrypt; AES-KW/KWP unwrap | 2 / 3 for CBC; 2 for unwrap | Shared inverse-only scalar, 3,848 B | Shipped as an exact one-kernel choice. Node and Chromium repeats stayed near parity; short CBC decrypt samples varied by about 1% around parity. |
| AES-CCM | 2 / 3 | Scalar, 3,722 B; SIMD, 4,063 B | Reject. Scalar one-file throughput was about 0.70× the split path at 4 KiB; SIMD was slower still. |
| AES-XTS encrypt | 1 / 2 | SIMD, 3,965 B | Reject the SIMD merge. It measured about 0.40× at 64 B; scalar encryption already uses one file. |
| AES-XTS decrypt | 2 / 3 | Scalar, 3,609 B; SIMD, 4,063 B | Reject. Both one-file candidates lost on 64 B calls; SIMD was also slower on 4 KiB in Node. |
| ChaCha/XChaCha AEAD and Salsa secretbox | 1 / 2 | One-file SIMD variants, 3,741–3,855 B | Reject. Short calls improved, but Chromium measured repeatable 4–9% losses at 4 KiB and 4–7% at 64 KiB + 1. Scalar-only operation already needs one family module. |
| Raw Salsa20/XSalsa20 | 1 / 2 | One-file SIMD variants, 2,539–2,738 B | Reject. Short calls improved, but Chromium measured about 5–10% lower throughput at 4 KiB and 6–9% at 64 KiB + 1. |
| Raw ChaCha20/XChaCha20 | 1 / 2 | One SIMD module | Keep the existing raw IETF entry and the new raw XChaCha entry. Both have a no-fallback SIMD selection and passed the short/bulk no-regression checks; XChaCha's repeated short-call gain is recorded above. |

CTR has no per-message Wasm initialization or finalization. The split scalar path
uses AES table and key-schedule entries during setup, then calls `ctr.r` once
per payload window; the scalar `aes-ctr.wasm` option has the same runtime call
count. The current 53,248-byte window means one call for 4 KiB and two for
64 KiB. SIMD dispatch can make scalar-prefix, vector-body and scalar-tail calls
within a window. A one-file SIMD candidate reduced that to one entry, but its
short-encryption losses disqualify it.

The retained scalar GCM module is 3,952 bytes and passes the fixed-memory audit.
Its `g` entry performs CTR then GHASH for each encryption window; its `d` entry
hashes ciphertext before decrypting a single-window message into private memory.
The finalization mode on `r` encrypts `J0` and hashes the length block in one
entry. At 4 KiB with 23 B of AAD, calls fall from five to three for both
encryption and decryption. At 64 KiB, encryption falls from seven calls to four;
decryption remains a two-pass operation so plaintext is not written before
authentication, and falls from seven calls to six.

I rebuilt split AES, CTR and GHASH controls from the same Clang `-O3` output
using Binaryen `-Os`, then compared them with the fused module under serial,
warmed, alternating paired Node, Chromium and WebKit runs. At 4 KiB, Node was
at parity to about 2% faster across all key sizes and directions. Chromium
repeated 2–5% gains for 64 B calls and stayed around parity at 4 KiB. WebKit
repeated 9–19% gains for 64 B decryption and stayed near parity at 4 KiB. The
AES-256 64 KiB runs stayed near parity in all three engines with wide sample
spread. No loss repeated beyond measurement noise, so keep the fused module.

### Follow-up call-count audit (2026-12-12)

The ChaCha/Salsa stream and Poly1305 exports already share one scalar family
module, while key-wrap rounds already loop inside Wasm. I tested four further
call-count candidates against matched current modules. A scalar ChaCha payload
export combines encryption and ciphertext authentication, saving one Wasm call
per payload window at 4 KiB and above; it fits at 3,934 bytes. Scalar-only
comparisons stayed near parity. With SIMD selected, Node measured 0.984× at
1 MiB and Chromium 0.97× at 256 B. Reject it. Folding
Poly1305's final length-block update into tag finalization saves one call per
AEAD message and fits at 3,967 bytes. Chromium repeated short-message losses,
so reject it. A first-window Salsa secretbox fusion fits at 3,608 bytes with
`-Oz` and passed its vectors, but matched Node runs found 64 B raw decryption at
0.958× and 64 KiB AEAD encryption at 0.988×, with intervals below parity;
reject it. For large CBC decryption,
decrypting and checking the padded tail window first saves one call at 64–128
KiB. Correctness passed, but paired Node runs measured 3–4% slower at those
sizes, so keep the existing validation pass. CCM, XTS, and earlier integrated
SIMD ChaCha/Salsa kernels remain rejected under the measurements above; key-wrap
rounds already loop inside Wasm.

The directional AES sessions accept `{ modules: { kernel } }` for these exact
single-module selections, with no fallback. Existing module maps remain
available for the other modes and optional split accelerators. This does not
justify changing the authenticated stream paths, CCM, XTS or Salsa SIMD
dispatch.

### Grouped scalar CTR retest (2026-12-12)

I compared the current grouped `ctr.wasm` (2,553 bytes) with the pre-group
kernel rebuilt from `b7d8b15` (2,983 bytes). Both pass the fixed-memory Wasm
audit; each public-call pair used the same current AES and GHASH modules,
retained key and output, and the processes alternated starting order. Two
idle-gated Node and Chromium runs found no repeat of the earlier 11% AES-128
1 MiB Chromium loss. Chromium AES-CTR stayed within 1% of parity at 1 MiB;
Node AES-CTR and AES-GCM stayed near parity or improved by about 0–2% in bulk.

The 16-byte AES-CTR control did show a small regression. Chromium repeated
roughly 2–3.5% slower grouped calls across all key sizes, with intervals below
parity; Node showed about 1–2% slower AES-192/256 calls, while AES-128 varied
around parity. The grouped kernel saves 430 bytes and retains its bulk result,
but it does not satisfy a strict short-call no-regression gate.

A 2,581-byte prototype skips the group-end calculation when the final window
has at most one block. It passes the fixed-memory audit and paired ciphertext
checks. Chromium improves 16-byte AES-128/192 by roughly 1.5–4.5%, while
AES-256 stays near parity; Node is mixed. WebKit stays near parity for short
calls but repeats 1–2% losses at 4 KiB for AES-192/256 and at 1 MiB for
AES-256. Reject this variant; no short-path implementation clears the
all-engine gate, and production sources remain unchanged.

### AES key-wrap loop counter follow-up (2026-12-20)

I tested replacing the per-block `count * j + i` counter calculation in the
RFC 3394 Wasm wrap/unwrap loops with a single running counter. Both rebuilt
modules passed the fixed-memory audit at 3,856 bytes for AES and 3,489 bytes
for inverse AES. KW and KWP round trips passed from small keys through 4 KiB.
Four 21-by-100 ms paired 4 KiB A/B runs had substantial host spread. Their
confidence intervals crossed parity, and the stable individual results stayed
within about 3%; there is no repeatable public-operation gain. Separate 4 KiB
CPU profiles attributed about 90–94% of KW time to AES rounds and about 4% to
the Wasm wrap loop, so this change would only affect a small fraction of time.
Reject the candidate and retain the current implementation.

### ChaCha SIMD partial-batch dispatch (2026-12-20)

I tested routing 193–255-byte stream tails through the four-block SIMD loop,
with the scratch length rounded to 256 bytes. The 4,054-byte candidate passed
the Wasm audit and a temporary boundary-vector expansion, including input/output
overlap and near-wrap counter cases. In 21 × 60 ms paired Node samples after
400 ms warmup, raw XOR ratios were about 1.27–1.34× across both directions;
AEAD was about 1.14–1.19×. Several reversed-order rows missed the spread gate.
The idle logs show 27–63% total CPU during Node timing and 17–59% during
Chromium timing, with a concurrent Chromium renderer at 90–98%. Controls at
192/256 bytes and 64 KiB measured near parity, but all these timings are
diagnostic under the host-load policy. I reverted the kernel and boundary
vectors without running AWASM/Noble comparisons. No throughput claim is made.

### AES-XTS SIMD/scalar Node comparison (2026-12-20)

Focused 21 × 100 ms pairs are diagnostic only. Although several comparisons
passed the paired-sample spread gate, their pre-run-idle-qualified timing logs
repeatedly exceeded the 25% total host-load limit. Do not treat these ratios as
a speedup claim without a clean independent repeat.

### Salsa SIMD high-word fast path (2026-12-20)

Rejected. A 3,337-byte candidate passed the Salsa/XSalsa correctness suite and
structural audit, but its scalar wrap predicate and select measured 0.99–1.00×
the current SIMD kernel. The probe also exceeded the host-load limit during
timing, so it provides no performance evidence for retention. The current
per-batch vector compare/subtraction remains unchanged.
