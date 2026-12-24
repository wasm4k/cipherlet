# Reference benchmarks

Run `bench/aes.mjs` in Node or `bench/browser.mjs` in Chromium. Keep optional
references untracked and build output and reports on a RAM disk.
No benchmark dependency is part of the library runtime.

### Refreshing the performance page

The [tracked performance page](../docs/performance.md) covers external baselines
only. Run one `BENCH_COMPARE` pair per process: `jsVsNoble`, `wasmVsAwasm`,
`jsVsNative`, `scalarVsNative` or `wasmVsNative`. AES also supports
`mergedScalarVsNoble`, `mergedScalarVsAwasm`, `mergedScalarVsAwasmClone` and
`mergedScalarVsScalar`. Use `jsVsSodium` and `wasmVsSodium` for XChaCha and
Salsa-family native calls. CCM/XTS have no matching noble/awasm public API.
Use `aes.mjs` for CTR/CBC/GCM, `extra.mjs` for CCM/XTS/KW/KWP, and
`chacha.mjs` for the stream families. For example, from the repository root:

```sh
BENCH_MODES=gcm BENCH_DIRECTIONS=encrypt BENCH_SIZES=4096 BENCH_CAPACITY=65536 \
  BENCH_KEY_BITS=256 BENCH_SAMPLES=15 BENCH_MS=65 BENCH_WARMUP_MS=550 \
  BENCH_COMPARE=wasmVsNative node bench/aes.mjs
```

Repeat in independent processes with `BENCH_REVERSE=1` on the second run
to reverse warmup and the first pair. Apply the host-load, sample-spread and
confidence checks. Record the measured revision, date, build, engine, reference
versions and key/output lifetimes. Report the median of paired baseline
time divided by cipherlet time with its 95% interval. Identify any result that
does not qualify as **inconclusive**, an unrun case as **not measured**, and
a missing baseline as **unavailable**. Replace old rows; keep raw pairs in
scratch. Include the `Wasm module set SHA-256:` line printed by
`node tools/performance-doc.mjs --check "$CRYPTO4K_BUILD_DIR"` for the measured
build. Short release CI timings remain in the release report.

For browser-native AES-GCM, build the browser bundle and run one pair per
process. Use `jsVsNative` for the JavaScript fallback, `scalarVsNative` for
scalar Wasm and `wasmVsNative` for SIMD Wasm. For example:

```sh
node tools/bundle.mjs
BENCH_COMPARE=wasmVsNative BENCH_SIZES=64,4096,65536 BENCH_CAPACITY=65536 \
  BENCH_KEY_BITS=256 BENCH_SAMPLES=15 BENCH_MS=80 BENCH_WARMUP_MS=800 node bench/browser.mjs
```

This measures completed encryptions on the loopback origin. The browser reuses
an imported `CryptoKey` and returns a new buffer for each awaited
`SubtleCrypto.encrypt` call. Cipherlet reuses its key and output and runs
synchronously. Both sides check ciphertext and tag against Node before and
after timing; key import and validation are outside the timed samples.

Browser benchmarks and `test/browser.mjs` also accept
`BROWSER_ENGINE=firefox` or `webkit`, with `BROWSER_EXECUTABLE` pointing to the
matching Playwright-compatible executable. Chromium remains the default.
Use separate output directories for each engine and record its reported version.
For an independent SpiderMonkey check without a browser, set `SPIDERMONKEY`
to its JS shell executable and run `node test/spidermonkey.mjs` after bundling.
Node supplies the oracle vectors; the shell runs the JS and Wasm backends.
This does not exercise Firefox's browser integration or SubtleCrypto.

| Reference | Selection in `BENCH_COMPARE` | API and setup |
| --- | --- | --- |
| [noble-ciphers](https://github.com/paulmillr/noble-ciphers) | `jsVsNoble`, `mergedScalarVsNoble` | Public CTR/CBC outputs reused; GCM allocates; key expansion per call. |
| [awasm-noble](https://github.com/paulmillr/awasm-noble) | `wasmVsAwasm`, `scalarVsAwasm` | Compiled single-thread Wasm; public outputs where supported; key expansion per call. |
| awasm-noble versus merged scalar AES | `mergedScalarVsAwasm`, `mergedScalarVsAwasmClone` | Standalone AES-CTR/GCM/CBC scalar mode kernels retain their key; clone compares with awasm's prepared stream. |
| awasm streaming | `wasmVsAwasmStream` | Complete `create/update/finish` operation with reused destination; includes stream allocation and final padding/tag. |
| awasm prepared stream | `wasmVsAwasmClone`, `scalarVsAwasmClone` | Public `clone/update/finish` from prepared state; excludes key/AAD setup but includes clone allocation. |
| awasm JS backend | `jsVsAwasmJs` | Generated JS reference using the same one-shot API; benchmark-only, never used by our handwritten fallback. |
| [asmCrypto](https://github.com/asmcrypto/asmcrypto.js) | `jsVsAsm`, `wasmVsAsm` | Public one-shot CTR/CBC/GCM; includes setup and allocated output. Archived, retained as a speed reference. |
| [StableLib](https://github.com/StableLib/stablelib) | `jsVsStablelib`, `wasmVsStablelib` | CTR/GCM with retained expanded keys and reused outputs. CBC is skipped because it has no supplied mode implementation. |

Set `AWASM_NOBLE` to the compiled `wasm.js` entry and optionally `NOBLE_CIPHERS`
to its AES entry. `AWASM_JS` defaults to `js.js` beside `AWASM_NOBLE`.
Set `ASMCRYPTO` to `asmcrypto.all.es5.mjs`, and `STABLELIB` to
the `node_modules/@stablelib` directory containing `aes`, `ctr`, and `gcm`.
The adapters were checked with noble-ciphers 2.4.0 and 2.5.0, awasm-noble
0.1.4 and 0.2.0, asmCrypto 2.3.2 and StableLib 2.0.1. Reports record versions and
entry hashes. The defaults remain noble, awasm, and the scalar/SIMD comparison.
Keep awasm-noble 0.1.4 for raw Salsa20/XSalsa20, KW/KWP and the generated JS
reference. [Version 0.2.0](https://github.com/paulmillr/awasm-noble/blob/0.2.0/README.md)
omits those targets. For its secretbox comparison select `BENCH_CIPHER=xsalsa`
and `BENCH_MODES=aead`.
`scalarVsAwasm` removes all our optional SIMD modules during setup; it works for
AES, ChaCha/XChaCha, Salsa/XSalsa and key wrapping in Node and Chromium.
`wasmVsAwasm` uses the modules available in the build manifest. Keep each pair
in a separate run. The awasm reference stays unchanged in both comparisons.
`mergedScalarVsAwasm` and `mergedScalarVsAwasmClone` use the standalone fused
`aes-ctr` and `aes-gcm` modules, plus the existing scalar forward/inverse AES
modules for CBC. They exercise the mode-session APIs with key setup outside the
timed calls. This distinguishes fused scalar modes from the split general AES
context and records the actual awasm SIMD target per mode. The awasm clone
comparison also excludes its prepared IV/AAD setup, while the merged scalar
one-shot call performs that setup on every timed operation, so those rows are
asymmetric and should not be read as isolated kernel throughput.
`mergedScalarVsNoble` uses noble-ciphers' public one-shot methods with the same
key, IV, AAD, input and direction. Its key expansion remains inside each timed
call, while cipherlet retains its prepared key.
The inspected awasm-noble 0.1.4 binaries use SIMD for GCM and the ChaCha/Salsa
families, but scalar instructions for CTR/CBC. Thus `scalarVsAwasm` describes
our selected backend, not a scalar-only reference. Recheck the reference binaries
when changing their version or build; reports retain their hashes.
Load asmCrypto's published module unchanged in the browser: bundling it with
esbuild strips `"use asm"` and disables its intended optimization path.

To compare scalar with scalar, use the published awasm-noble package with
both source and shipped wrappers. Install its pinned `@awasm/compiler` in
scratch (0.1.3 for the 0.1.4 tarball), then run:

```sh
AWASM_COMPILER="$REFERENCE_COMPILER/codegen.js" \
  node bench/build-awasm-scalar.mjs "$REFERENCE_SOURCE" "$SCALAR_REFERENCE"
AWASM_NOBLE="$SCALAR_REFERENCE/wasm.js" BENCH_COMPARE=scalarVsAwasm \
  node bench/chacha.mjs --browser
```

The builder copies the unmodified pinned source to a fresh scratch directory,
reproduces each shipped binary before changing compiler options, and checks the
scalar binaries for vector instructions. Reports include compiler flags and
binary hashes. For AES-GCM, the pinned compiler must lower explicit vectors and
expand byte shuffles into scalar integer operations. Folding byte order into
memory operations passes binary inspection but produces incorrect tags. The
builder checks the rebuilt GCM against Node/OpenSSL, including partial blocks,
nonstandard IVs and tampering, before publishing the audit manifest. Preserve
separate results against the shipped library.

In Node, `wasmVsNative`, `scalarVsNative` and `jsVsNative` compare AES CTR/CBC/GCM with
OpenSSL, including per-message setup and output allocation. Reports record
the OpenSSL version. In browsers the same selections use SubtleCrypto for
GCM encryption, as described above.

Fixtures use deterministic pseudorandom keys, IVs, AAD, and messages.
`BENCH_PATTERN=repeat` reproduces the former repeated-byte fixture for comparison.
Inputs are plain `Uint8Array` in both engines. Every adapter is checked against
Node-generated expected bytes before and after timing. Fixed benchmark nonces
must never be copied into application code.

These are public-call measurements with different key and memory lifetimes,
not isolated AES-round measurements. Initialization of cipherlet is excluded;
noble and one-shot awasm expand and clear keys per message. The clone comparison
also retains the fixed benchmark IV and AAD. Streaming decryption is
timed through authentication/padding completion before the result is consumed.
StableLib 2.0.1 GCM needs its reused destination tag cleared; that cost is timed.
Measure isolated pairs in fresh processes before accepting performance claims;
allocating references can disturb later measurements through garbage collection.
For AES, the Node and browser runners both accept `BENCH_WARMUP_MS` per
implementation and record the duration in the report. The default is the larger
of 250 ms and three sample durations. See the [development guide](../DEVELOPMENT.md)
for the sampling, capacity and noise limits.

On Linux, an optional idle gate schedules one pinned command:

```sh
python3 bench/idle.py --log "$RUN_DIR/host.jsonl" -- \
  node bench/chacha.mjs --browser
```

It waits for three consecutive two-second polls with total CPU activity at most
25% and the selected physical core's logical CPUs at most 20%. It selects a
quiet permitted core by default; use `--cpu` to choose one explicitly for the
current machine. It records load before and during the command
without changing other workloads. These polls do not replace timing stability
gates or guarantee an idle VM host. Keep busy-host diagnostics separate from
qualifying runs even when their paired timing spreads pass.
On the tested Linux host, affinity setters and getters reported the requested
mask while a busy-loop probe did not follow it. Verify actual CPU placement
before relying on sibling-load qualification; checking affinity masks alone
is insufficient on that host.

When a change of direction or message size produces a large timing jump,
repeat that case in isolation. Compare two separately loaded copies of the
same build to check warmup bias. An unstable control invalidates the comparison
even if the paired spread passes.

For implementation research, inspect [RustCrypto's fixsliced AES and compact
variant](https://docs.rs/aes/latest/src/aes/lib.rs.html),
[BearSSL's portable AES/GHASH](https://www.bearssl.org/constanttime.html),
and the portable AES/GHASH in the existing BoringSSL, AWS-LC, OpenSSL, LibreSSL,
and Mbed TLS references. [aes-wasm](https://github.com/jedisct1/rust-aes-wasm)
wraps Zig's crypto implementations and targets WASI; it needs a separately
validated browser adapter before its published numbers are comparable.
Native assembly results do not establish Wasm speed. Any adopted optimization
still needs the 4096-byte, stack, correctness, and measured-gain gates.

[Monocypher 4.0.2's Poly1305](https://github.com/LoupVaillant/Monocypher/blob/4.0.2/src/monocypher.c)
also supplies a useful scalar reference: clamping allows full 32-bit message
words and 64-bit product sums. This project's adaptation retains its existing
fixed state and short-block contract. Native 64-by-64-to-128 multiplication
implementations are not directly equivalent to the available Wasm operations.

`node bench/chacha.mjs` compares ChaCha20 and ChaCha20-Poly1305 with noble-ciphers
and awasm-noble; add `--browser` for Chromium. Use `BENCH_MODES=xor,aead` and the
same size, direction, capacity and sampling settings as AES. `NOBLE_CHACHA`
optionally selects a different noble ChaCha entry. Both implementations support
caller outputs for raw streams and AEAD. The adapters reuse these outputs.
`BENCH_COMPARE=wasmVsNative,jsVsNative` adds a Node-only
comparison including native per-message setup and output allocation. Each
adapter is checked against native expected bytes before and after timing.
Use `BENCH_COMPARE=wasmVsScalar BENCH_VARIANT_GATE=1` to enforce the 20% ChaCha
SIMD retention gate for selected inputs of at least 4 KiB. Keep scalar and SIMD
reference results distinct; optional module availability changes the outcome.

Stream benchmarks also support `wasmVsAwasmClone` and `scalarVsAwasmClone`.
The reference retains prepared key/nonce/AAD state and reuses the destination,
but its public `clone()` still allocates stream scratch. Include `finish()` and
tag verification in every timed call; secretbox has a tag prefix.

For a Wasm kernel change, point `BENCH_CANDIDATE_DIR` at a second build and
select `candidateScalarVsScalar` or `candidateWasmVsWasm` in `bench/chacha.mjs`.
Both sides use the current JS wrapper and identical vectors. Reports include
the module hashes and the SIMD backends actually selected at setup.

Set `BENCH_CIPHER=xchacha` for the corresponding XChaCha20/Poly1305 comparisons.
It uses 24-byte nonces, the same modules and the same sampling rules. Expected
bytes come from an independent HChaCha permutation followed by Node's ChaCha
implementation. Node/OpenSSL has no matching XChaCha API; the optional libsodium
adapter below supplies native timings. Reports use separate `xchacha-*` filenames.

For native ChaCha/XChaCha/Salsa/XSalsa comparisons, build the optional N-API
adapter against installed Node headers and load an installed libsodium library:

```sh
cc -O2 -fPIC -shared -I"$NODE_INCLUDE_DIR" bench/sodium.c -ldl \
  -o "$CRYPTO4K_BUILD_DIR/sodium.node"
BENCH_CIPHER=xsalsa BENCH_COMPARE=wasmVsSodium,jsVsSodium node bench/chacha.mjs
```

Set `SODIUM_LIBRARY` to the native library file and `NODE_INCLUDE_DIR` to the
directory containing `node_api.h`. `SODIUM_ADDON` can override the adapter path.
This POSIX benchmark helper is excluded from the package runtime. It calls
libsodium's [stream](https://doc.libsodium.org/advanced/stream_ciphers),
[AEAD](https://doc.libsodium.org/secret-key_cryptography/aead), and
[secretbox](https://doc.libsodium.org/secret-key_cryptography/secretbox) APIs
with reused outputs, including N-API validation overhead. Library initialization
is untimed; version and library hash are recorded. Outputs are checked against
the same independent vectors before and after every measurement.

`node bench/setup.mjs` measures context creation, the first operation and
destruction separately; add `--browser` for a browser run. It covers AES with
and without GCM, XTS and all stream factories against independent ciphertext
oracles. `BENCH_SETUP_SIZE` defaults to 64 bytes, `BENCH_SETUP_BATCH` to eight
live contexts, and `BENCH_BACKENDS` to `js,scalar,wasm`. Samples include normal
garbage collection and use warm process/compilation caches; these are not cold
startup or retained-key throughput measurements. Reports include raw samples
and spread in the build directory. Apply the same host-idle policy, and use
adjacent paired lifecycle measurements to decide between implementations.
Set `BENCH_PREPARED=1` to reuse `prepareModules()` results; compilation then occurs
outside the measured lifecycle. The default includes module construction for
each context. Both modes retain independent memory and key expansion.

To compare the full cost of a fresh AES-256-GCM key, run one pair and one
message count per Node process:

```sh
for n in 1 8 64; do
  BENCH_MESSAGES_PER_KEY=$n BENCH_COMPARE=jsVsNoble node bench/gcm-lifetime.mjs
done
```

Use `jsVsNative`, `wasmVsAwasm`, or `wasmVsNative` for the other pairs.
Each timed batch advances a deterministic key counter, encrypts the selected
number of 4 KiB messages, and destroys the cipherlet context. Each message has
a distinct 12-byte nonce under that key, 32 bytes of AAD and a 16-byte tag.
Cipherlet reuses caller output buffers; noble, awasm and Node/OpenSSL allocate
one complete result per message. All sides retain the batch's results. Wasm
compilation and fixture preparation are outside the measurement; no RNG is timed.
Both sides check every ciphertext and tag against SubtleCrypto before and
after timing, using a different check key for the second pass.

The JSON files in the build directory report nanoseconds **per key**, including
all its messages. Divide by the message count for amortized latency. The runner
accepts 1–256 messages and the usual `BENCH_SAMPLES`, `BENCH_MS` and
`BENCH_WARMUP_MS` settings. Archive reports in scratch between repeats.
Apply the same placement, load and spread checks to each count independently.
Nearby counts can help locate a possible crossover; report one only when
the opposite directions repeat in qualifying runs.

For a Wasm reference comparison, set `BENCH_WASM_INSTANCES=1` to open every
fresh key on the same caller-owned instance set. `BENCH_COMPARE=wasmInstancesVsPrepared`
compares that complete lifetime with fresh instances of already compiled modules.
`wasmVsPriorModules` compares two audited binary sets on the ordinary path;
set `BENCH_PRIOR_BUILD` to the other build. `BENCH_REVERSE=1` reverses warmup
and starting order for an independent repeat.

Profile separately from throughput measurement. For example:

```sh
PROFILE_CIPHER=chacha PROFILE_MODE=aead PROFILE_BACKEND=js \
  node --cpu-prof --cpu-prof-dir="$CRYPTO4K_BUILD_DIR" --trace-opt --trace-deopt \
  bench/profile.mjs > "$CRYPTO4K_BUILD_DIR/jit.log" 2>&1
```

Public profiles support AES `ctr/cbc/gcm/ccm/kw/kwp`, ChaCha/XChaCha
`xor/aead`, Salsa `xor`, XSalsa `xor/aead`, and XTS `xts`.
`PROFILE_CIPHER` selects `aes/chacha/xchacha/salsa/xsalsa/xts`;
`PROFILE_MODE` selects the operation. `PROFILE_DIRECTION=decrypt` profiles opening
after preparing ciphertext and checking the result. `PROFILE_SIZE`,
`PROFILE_SECONDS`, and `PROFILE_KEY_BITS` control the fixture (XTS uses two keys
of the selected length). Set `PROFILE_SCALAR=1` to exclude optional accelerators.

`PROFILE_SCOPE=lifetime PROFILE_CIPHER=aes PROFILE_MODE=gcm` profiles one
encryption per fresh key, including context creation and destruction. Wasm
reuses prepared modules. Use this scope to identify setup costs separately
from the paired reference measurements. Run
`node bench/profile-report.mjs --aes-lifetime "$RUN_DIR/cpu.cpuprofile"` to
attribute samples to creation, encryption and destruction by call stack. GC
samples are counted separately.

For retained-key AES-GCM encryption, use `PROFILE_SCOPE=public`. The fixture
reuses the context and caller buffers, advances the nonce for each message and
checks the ciphertext and tag against Node/OpenSSL before and after sampling.

`PROFILE_CPU="$RUN_DIR/cpu.cpuprofile"` starts inspector CPU sampling after
setup and a 500 ms warmup. Use `PROFILE_ALLOC="$RUN_DIR/alloc.json"` in a
separate run to sample allocations, including objects collected during the run.
`node bench/allocation-report.mjs "$RUN_DIR/alloc.json"` reports estimated
allocation bytes per operation and their call stacks. This measures allocation
volume, including temporary views; it does not measure retained memory or new
data buffers. Harness and inspector allocations appear separately in the stacks.

With V8's `--allow-natives-syntax`, `PROFILE_SHAPES=1` checks public contexts
for fast properties and matching hidden classes across two instances. For
property feedback, use `--log-ic --log-maps --no-logfile-per-isolate` with
`--logfile="$RUN_DIR/v8.log"`. Keep these diagnostic flags out of timing runs.
`PROFILE WARM` and `PROFILE END` delimit the warmed workload in JIT traces.
Fast properties and optimized code are diagnostic evidence, not speed claims.
See V8's [property layout explanation](https://v8.dev/blog/fast-properties) and
the inspector's [allocation sampling protocol](https://chromedevtools.github.io/devtools-protocol/tot/HeapProfiler/)
for the meaning of these diagnostics.

`PROFILE_SCOPE=kernel` calls the private cores directly, excluding public copies
and mode framing. Supported kernels are AES `cbc/ctr/ghash/mac` and
ChaCha/Salsa `xor/poly1305`; sizes must be multiples of 128 bytes (256 for
Salsa SIMD `xor`). AES sizes above 52 KiB repeat calls through its fixed window.
These fixtures
reuse state for profiling and are not application examples or public API timings.
For example:

```sh
PROFILE_SCOPE=kernel PROFILE_CIPHER=chacha PROFILE_MODE=poly1305 \
  PROFILE_BACKEND=wasm node --print-wasm-code --trace-wasm-compilation-times \
  bench/profile.mjs > "$CRYPTO4K_BUILD_DIR/wasm-code.log" 2>&1
```

V8's `--print-opt-code --print-opt-code-filter=updatePairs` inspects the bulk
JavaScript Poly1305 loop. Use `update` for short inputs and tails.
`--print-wasm-code` includes baseline and
optimized kernel machine code; compare the optimized tier. Engine register
spills use its native stack, independently of the audited absence of a Wasm
linear-memory stack. Distinguish warmup deoptimizations from recurring cipher
deoptimizations. Keep code dumps and CPU profiles in scratch; confirm changes
with tracing disabled and paired public-operation comparisons in both engines.

`node bench/profile-report.mjs profile.cpuprofile` reports exclusive,
time-weighted samples by function. It separates Wasm kernels, JS/Wasm boundary
calls, native memory/instance constructors, GC and harness/Node frames.
V8 can charge AES asm.js execution to an entry frame in `aes-js.js`.
The report groups those samples under `asmJsEntry`. The
transfer group covers work attributed to `load`, `copy`, `source` and `shift` in
the original `src/buffer.js`; it includes their checks, and native or inlined
work can be charged to a caller. Bundled profiles need source locations
inspected separately.

Pass `--wasm-dir "$CRYPTO4K_BUILD_DIR"` with the same build and V8 version to
label anonymous Wasm functions with their module and export (for example,
`ctr-simd.r` for AES-CTR and `ctr-simd.u` for GHASH). This runs after profiling;
unmatched frames remain unnamed. Sample percentages do not measure speedups.

`bench/kernels.mjs` separately compares scalar stream or Poly1305 cores with an
audited scalar reference. Select `BENCH_CIPHER=chacha` or `salsa`,
`BENCH_MODES=xor` or `poly1305`, and optionally `--browser`. These use identical
complete-block lengths fitting both private windows, with an independent oracle
before and after timing. They exclude public framing and copies, so their ratios
must never be presented as application throughput.

`BENCH_CIPHER=salsa` or `xsalsa` uses the same stream harness with the Salsa
references (`NOBLE_SALSA` optionally overrides noble's entry). Raw Salsa uses
`xor` only; XSalsa also supports `aead` for secretbox. Noble secretbox requires
extra caller scratch, allocated outside timing. The awasm secretbox adapter
reuses an exact-length destination.
Expected bytes use an independent Salsa/Poly1305 oracle. Native comparisons use
the optional libsodium adapter. Compare the SIMD build separately from scalar.

`node bench/extra.mjs` compares AES-KW/KWP with both references; add `--browser`
for Chromium. `BENCH_MODES=ccm,xts BENCH_COMPARE=wasmVsNative` measures Node native
context, since these reference packages do not implement CCM/XTS. All use the
existing size, direction, sampling and capacity options. Native timings include
per-message setup and allocation; correctness vectors also run in the browser.
Use `BENCH_MODES=xts BENCH_COMPARE=wasmVsScalar` to compare both XTS accelerators
with scalar XTS, including in Chromium. `forward-simd.wasm` accelerates encryption;
`inverse-simd.wasm` accelerates decryption. Both are optional and independent.
CCM/XTS have no matching awasm API; `scalarVsNative` compares their scalar
implementation with Node/OpenSSL, using the same policy as `wasmVsNative`.
`BENCH_KEY_BITS=128` or `256` selects each half of the XTS key.
`BENCH_VARIANT_GATE=1` requires stable lower confidence bounds of at least 1.2
for the selected cases of at least 4 KiB. Include smaller sizes separately to
check dispatch overhead and scalar fallback behavior. A selection without a
bulk case mapped to a SIMD kernel fails the gate.

To measure the one-direction public Wasm entries, run `node bench/wasm-sessions.mjs`.
It encrypts with AES-CBC and AES-GCM and runs raw ChaCha20 XOR, using only the
selected binaries. Choose `BENCH_COMPARE=sessionVsGeneral`, `sessionVsAwasm`
or `sessionVsNative`. Keys are retained; each timed encryption uses a fresh
IV in its series. Use `BENCH_REVERSE=1` for the independent repeat.
