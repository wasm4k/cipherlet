# Development

New algorithms must fit all per-context linear memory in one fixed 64 KiB page, independent of message capacity, including the JavaScript fallback. Reuse bounded windows for larger inputs. Additional pages require a separate explicit decision and documented justification; GCM's second page for GHASH tables is the existing exception.

Provide Clang/LLD, Binaryen `wasm-opt`, WABT (`wasm2wat`, `wasm-validate`), Python and Node. Set `CRYPTO4K_BUILD_DIR` to a directory on a RAM disk. Tool locations can be supplied with `CLANG`, `WASM_OPT`, `WASM2WAT` and `WASM_VALIDATE`; nothing is installed into external tool directories.

From a source checkout, `npm run package` rebuilds and audits all Wasm modules,
validates ES5 runtime syntax, stages a complete package under `CRYPTO4K_BUILD_DIR`,
and writes the tarball to its `release` subdirectory. Set `ACORN` to its
installed development module entry. `npm run test:package` installs
that tarball into scratch and checks each format, algorithm entry, declarations,
browser loading and CSP behavior. It inspects consumer bundles to verify that
unused algorithms and payloads contribute no output. It also uses `TSC`,
`ESBUILD`, `PLAYWRIGHT` and the browser
selection described below. Direct `npm pack` from the source checkout rejects
missing generated artifacts. Generated package files and reports remain untracked.

Publication metadata targets the unscoped `cipherlet` package and
`https://github.com/wasm4k/cipherlet`. `publishConfig` selects the public npm
registry, public access and the `latest` tag. The intended npm owner is
`myfreeer`; the GitHub organization does not determine npm ownership.
Before publication, check that `npm whoami` returns `myfreeer`. Keep the
version in `package.json`, the README, usage examples and
release notes in sync. New tarball contents require a new published version.

Regular CI runs one Linux job with a five-minute timeout, including tool setup
and artifact upload. It builds and audits all kernels, runs AES and runtime
regressions, checks the installed package (ESM/CJS, types, tree shaking and browser
CSP), and measures AES-CTR/GCM and ChaCha20-Poly1305 at 4096 bytes. Select `full`
when manually dispatching CI for a single job with a ten-minute timeout. It adds
all Node and browser correctness tests, 30 seconds of differential fuzzing, and
84 public-operation measurements covering all algorithms, both directions and
small/bulk inputs. These are elapsed runner-time limits, not promises about
network setup speed; exceeding a limit fails the run. No test matrix multiplies
the budget. The same suites run locally with `npm run ci:quick` or `npm run ci:full`
after configuring the tool paths. See `tools/ci/package.json` and its lockfile for
the isolated development dependencies; consumers receive none of them.

Fuzzing uses independent Node/SubtleCrypto and array-state oracles, tests all
backends, and exercises tampering, aliasing and window boundaries. CI derives
its seed from the commit, run and attempt; `FUZZ_SEED` overrides it. Replay a
failure with the reported `FUZZ_SEED` and `FUZZ_CASE` using `npm run test:fuzz`.
`FUZZ_MS` controls standalone runs up to 60 seconds. Generated reports stay in
scratch and CI artifacts. Timing uses warmed, serial, alternating adjacent pairs;
noisy ratios are inconclusive and do not fail CI. Correctness and structural
failures do. Full CI measures 256-bit keys (two such keys for XTS), three input
sizes, 100 ms warmup per implementation and nine 15 ms pairs, comparing JS with
noble-ciphers and Wasm with awasm-noble where available; CCM/XTS use native
OpenSSL comparisons. This bounded
CI matrix does not replace longer profiling across engines and key sizes.

The `Release` workflow is manual and accepts only the committed version on
upstream `main`. It always runs the full suite, with eight minutes for verification
and two for publication: at most ten runner minutes total. Leave `publish` off
to inspect artifacts without publishing. Enable it to publish the exact tested
tarball, including its generated `PERFORMANCE.md`; publication never rebuilds.
Packaging re-audits the existing binaries and rejects measurements whose package, version,
runtime source hash or Wasm hashes no longer match. `SHA256SUMS` accompanies the
artifact. The report includes medians, paired confidence intervals, noise status,
reference versions and the CI run link; raw samples remain separate CI artifacts.

[Current performance](docs/performance.md) is the tracked snapshot of public
operations against external libraries and native APIs. CI and packaging check
its fingerprint of runtime, build and benchmark inputs and the SHA-256 of the
actual Wasm module set. Public reports show runtime and native-library major
versions with generic platform details. They omit patch-level versions and CPU
models.
If the fingerprint or module digest changes, update or extend its measurements
and input stamp, then run
`node tools/performance-doc.mjs --check "$CRYPTO4K_BUILD_DIR"` after the build.
Do not clear the tracked comparison document when inputs change. The check
prints the current binary digest and fails without modifying the document when
the stamp is stale. Documentation-only changes need no update. Replace or
extend the snapshot with measurements of that implementation; Git keeps the
history. Keep compiler settings, measured binaries, engine family, API and
reference-library versions identifiable. Remeasure if the compiler settings,
measured binaries, engine family, API or reference versions change, even if the
sources are identical. See the [benchmark guide](bench/README.md#refreshing-the-performance-page)
for the comparisons and reporting rules.

For the first publication, select `token` and set the `npm` environment's
`NPM_TOKEN` to a publishing token owned by `myfreeer`; CI verifies that account.
For later releases, configure npm's [trusted publisher](https://docs.npmjs.com/trusted-publishers/)
for organization `wasm4k`, repository `cipherlet`, workflow `release.yml` and
environment `npm`, then select `oidc`. The workflow has no push or tag publication
trigger and changes neither source versions nor Git tags. Verify the repository
links and private vulnerability-reporting option before the first public release.

Algorithm modules own validation, bounded windows and cipher operations. They
import neither backend: callers pass an implementation from the matching
`*-js` or `*-wasm` entry. Keep each public entry's implementation in that source
file; do not add forwarding modules or an aggregate runtime entry. The
test/benchmark harness in `test/library.js` selects both backends for shared
fixtures and is excluded from the package. ESM generation changes module
boundaries only and preserves the handwritten function bodies.

Backends return their operations and one byte/word view pair directly. Cipher
operations, transfer helpers and JS Poly1305 reuse those views; the AES asm.js
module constructs its own heap views to preserve its validation contract.
AES backends initialize tables during setup and expose direct key-setup
functions. Do not add another state wrapper or forwarding setup closures.

AES reserves bytes 0..8703 for tables, 8704..9791 for keys and mode state, and
9792..11711 for SIMD key bitplanes. A 112-byte gap for aligned SIMD prefixes
precedes the 53,248-byte payload window at 11824. GCM's GHASH table fills
page two. ChaCha uses 256 bytes of state and a 65,280-byte window. Salsa
reserves 256 bytes of state and 32 bytes of secretbox scratch, followed by
a 65,024-byte window and 224 bytes of tail space. These
layouts are private and must match the exact JavaScript/backend/kernel revision.

```sh
python3 tools/build.py --features=simd128
node test/aes.mjs
node test/chacha.mjs
node test/salsa.mjs
node test/aes-modes.mjs
node test/runtime.mjs
node bench/aes.mjs
```

The build rejects oversized modules, function imports, start functions, stack-pointer accesses, memory growth and incorrect memory limits. New modules default to a one-page maximum; the AES/GHASH exception is explicit in the build policy. `--stack-first`, a zero stack size and a zero global base remove Clang's reserved prefix. The only import is fixed memory shared by the modules. Initialization is explicit; scalar state resides in Wasm locals. The 4096-byte limit is a project compatibility constraint; [Chromium raised its original synchronous compilation limit in 2023](https://chromium.googlesource.com/chromium/src/+/d1a1a8fdd9b28feaf5d3accc0578092444a1083e).

Feature tuning remains open. `tools/build.py --features=simd128,bulk-memory,sign-ext` explicitly enables those extensions in Clang and Binaryen; `--help` lists the supported switches. Selecting `simd128` also builds `ctr-simd.wasm`, `forward-simd.wasm`, `inverse-simd.wasm`, `chacha-simd.wasm` and `salsa-simd.wasm`; all scalar binaries are built with SIMD disabled and audited for scalar instructions. Omit that feature for a scalar-only build. The final validator disables every unselected extension, including compiler defaults. The package build therefore enforces MVP for scalar kernels and MVP plus fixed-width SIMD for accelerators. Use a separate `--out` directory on the RAM disk for each variant. Auto-vectorization stays disabled: SIMD uses explicit `wasm_simd128.h` intrinsics. Feature flags alone are not evidence of a speedup.

For benchmarks, set `AWASM_NOBLE` to the compiled reference's `wasm.js` and optionally `NOBLE_CIPHERS` to its AES entry. The default noble source is in `references/`. Results stay in the build directory. Benchmarks compare warmed public APIs, reuse caller outputs where supported, and state that cipherlet retains expanded keys. Set `BENCH_GATE=1` to require a stable win for every selected comparison. `BENCH_VARIANT_GATE=1` requires a SIMD build and at least a 20% gain over scalar Wasm for measured CTR/GCM and SIMD CBC decryption inputs of 4 KiB or more. Do not generalize results across CPUs, engines, sizes or key reuse patterns. SIMD retention is supported by repeated bulk Chromium measurements; some sizes and engines still produce inconclusive samples. The overall performance gate remains open, particularly CBC encryption and JavaScript CTR cases near parity with references. See [the experiment notes](bench/experiments.md) for retained and rejected candidates.

Run benchmarks serially on an idle host; CPU affinity can reduce migration but cannot eliminate host interference. Each comparison uses adjacent samples with alternating order, after warmup. Gates use the lower bound of a bootstrap 95% interval for the median paired speed ratio. They reject fewer than nine pairs, ratio interquartile spread above 10%, or either timing spread above 15%. Stable samples alone cannot rule out systematic host interference. Noisy results are inconclusive: retain them in scratch, lengthen samples and repeat in fresh processes. Require repeatable gains before keeping a variant. `BENCH_SAMPLES` (default 15) and `BENCH_MS` (default 100) control sampling; raw pairs and uncertainty are saved with each report.

Set `BENCH_KEY_BITS` to 128, 192 or 256 (default) in either benchmark. `BENCH_SIZES`, `BENCH_MODES` and `BENCH_DIRECTIONS` accept comma-separated lists. Keep `BENCH_CAPACITY` fixed across repeats: it defaults to the largest input, and capacity affects output copying. `BENCH_COMPARE=wasmVsScalar` isolates variant measurements from allocating reference APIs; omit it to compare against both references too. Tune mode, direction, counter width and key length independently. Additional binaries may trade total download size and setup cost for larger hot loops within each module's cap. Keep whole block loops in Wasm and select variants during explicit context setup. Measure complete public calls as well as kernels; copies, authentication and key setup can erase a kernel-level gain.

Benchmarks default to deterministic pseudorandom data; `BENCH_PATTERN=repeat` selects the former repeated-byte fixture. Reports include reference versions and entry hashes. Optional awasm streaming, asmCrypto, and StableLib comparisons and their setup policies are described in [the reference guide](bench/README.md).

`tools/bundle.mjs` creates an ES5 browser test and benchmark harness (never packaged) and checks syntax using external `TERSER` and `ACORN` module paths, preserving the integer backend’s `"use asm"` directive. `test/browser.mjs` uses external `PLAYWRIGHT` and `CHROMIUM` paths to check real browser execution against SubtleCrypto. Browser tests and benchmarks also accept `BROWSER_ENGINE=firefox` or `webkit` with `BROWSER_EXECUTABLE`; see the [reference guide](bench/README.md) for scalar reference builds, kernel diagnostics and host-idle polling. Type-check `test/types.ts` with TypeScript using `--noEmit --strict --target es5 --lib es5,es2015.core,dom`. Async code exists only in development tools and independent WebCrypto tests.

Keep source and concise maintenance notes tracked; keep generated binaries, reference libraries, machine details and raw measurements untracked. Continue AES optimization alongside ChaCha20/Poly1305; evaluate legacy 3DES interoperability separately. Additional module splits and SIMD require a repeatable improvement of at least 20% in the public operation. Every SIMD variant must include a scalar fallback selected during synchronous setup. Both variants must pass the same 4096-byte and stack checks.
