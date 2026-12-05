# crypto-4k

Synchronous AES-CTR/CBC/GCM/CCM, AES-KW/KWP, AES-XTS, ChaCha20/XChaCha20 and Salsa20/XSalsa20 with their authenticated modes, with freestanding Wasm cores and handwritten ES5 JavaScript fallbacks. AES-128, AES-192 and AES-256 are supported. Every Wasm module must fit in **4096 bytes**, including its data and metadata.

Install the review package with `npm install ./crypto-4k-0.0.1-alpha.1.tgz`.
The package has no runtime dependencies or installation hooks. ESM and
CommonJS have separate files for each algorithm, with matching TypeScript
declarations. The ESM index uses static re-exports so bundlers can remove
unused algorithms. Import individual byte entries to include the Wasm you need.

```js
var createAES = require('crypto-4k/aes').createAES;
var prepareModules = require('crypto-4k/prepare').prepareModules;
var modules = prepareModules({
  aes: require('crypto-4k/bytes/aes'),
  inverse: require('crypto-4k/bytes/inverse'),
  ctr: require('crypto-4k/bytes/ctr'),
  ghash: require('crypto-4k/bytes/ghash'),
  ctrSimd: require('crypto-4k/bytes/ctr-simd'),
  inverseSimd: require('crypto-4k/bytes/inverse-simd')
});
var aes = createAES(keyBytes, {
  backend: 'wasm',
  modules: modules,
  capacity: 65536
});
var length = aes.gcmEncrypt(nonceBytes, plaintextBytes, outputBytes, aadBytes);
// outputBytes[0..length) contains ciphertext followed by the tag.
var opened = aes.gcmDecrypt(nonceBytes, ciphertextAndTag, plaintextOutput, aadBytes);
// opened === -1 means authentication failed; plaintextOutput is untouched.
aes.destroy();
```

Each `crypto-4k/bytes/*` entry decodes its embedded base64 synchronously and
exports a `Uint8Array`. CommonJS returns the array directly; ESM uses a default
export. Decoding happens once per loaded entry and requires neither `Buffer`
nor `atob`. Treat these shared arrays as read-only. Importing the API or bytes
does not compile Wasm, create context memory or initialize keys.

```js
import { createChaCha20, prepareModules } from 'crypto-4k';
import chacha from 'crypto-4k/bytes/chacha';
import chachaSimd from 'crypto-4k/bytes/chacha-simd';

var modules = prepareModules({ chacha: chacha, chachaSimd: chachaSimd });
var cipher = createChaCha20(keyBytes, { modules: modules });
```

This named ESM import retains ChaCha's code and the two requested payloads.
AES and Salsa are removed by tree shaking. Direct algorithm entries are also
available in both formats:

| Entry | Exports |
| --- | --- |
| `crypto-4k/aes` | `createAES` |
| `crypto-4k/aes-xts` | `createAESXTS` |
| `crypto-4k/chacha20` | `createChaCha20` |
| `crypto-4k/xchacha20` | `createXChaCha20` |
| `crypto-4k/salsa20` | `createSalsa20` |
| `crypto-4k/xsalsa20` | `createXSalsa20` |
| `crypto-4k/prepare` | `prepareModules` |

CommonJS callers should require these entries to load only their chosen
algorithm. Requiring the package root loads all factories. Each factory
includes its JavaScript fallback and the operations exposed by its context;
`aes` includes CTR/CBC/GCM/CCM/KW/KWP, while XTS has its own entry. Algorithms
reuse their shared helpers within each format.

ESM uses native imports and exports in both Node and browsers. CommonJS and
ESM have independent runtime instances and decoded byte arrays. Keep prepared
module handles and their consuming factories in the same format and package
instance; raw `Uint8Array` bytes work with either format.

Without a bundler, import `dist/esm/<algorithm>.mjs` and
`dist/esm/bytes/<name>.mjs` by URL to load one algorithm and its dependencies.
The optional `dist/browser/crypto4k.js` classic script exposes the complete
`crypto4k` API. Runtime function bodies and the classic/CommonJS builds use
ES5; ESM entries add module syntax. Distributed builds preserve the integer
core's `"use asm"` directive. Further bundling can remove it or rewrite the
core; use the distributed builds when preserving asm.js compilation matters.

Raw files are available as `crypto-4k/wasm/<name>.wasm`. In Node, resolve an
asset with `require.resolve('crypto-4k/wasm/chacha.wasm')` and read it using the
application's file loader. Browser applications can serve the files and load
their bytes before context creation. A raw `.wasm` asset is not a JavaScript
byte export; its loading is controlled by the application.

| Module names | Purpose |
| --- | --- |
| `aes`, `inverse`, `ctr`, `ghash` | Scalar AES and GCM; omit `ghash` with `gcm: false`. |
| `ctr-simd`, `inverse-simd`, `forward-simd` | Optional AES accelerators; forward SIMD is for XTS. |
| `chacha`, `chacha-simd` | ChaCha/XChaCha and their Poly1305 modes; SIMD is optional. |
| `salsa`, `salsa-simd` | Salsa/XSalsa and secretbox; SIMD is optional. |

Load the module bytes before creating a context; compilation and instantiation use synchronous constructors. The library performs no I/O. Use `backend: 'js'` for the fallback. The default `auto` selects Wasm when supplied and available, otherwise JavaScript. There are no workers, pools, promises or implicit cryptographic initialization.

Under a restrictive Content Security Policy, Wasm compilation requires
permission such as `script-src 'self' 'wasm-unsafe-eval'`. This applies to
both external binaries and embedded bytes. Base64 decoding uses ordinary
JavaScript and requires no `eval` permission. If policy prohibits Wasm,
explicitly select `backend: 'js'`. See the
[CSP Wasm integration](https://www.w3.org/TR/CSP3/#wasm-integration).

The Wasm ABI is private and may change in any release, including patch
releases. Use the wrapper and all scalar/SIMD binaries from the same exact
package release, or the same source revision when building locally. Mixing
versions and calling kernel exports directly are unsupported. Upgrade cached
assets together using versioned URLs. Runtime validation does not verify a
binary's package version. The documented JavaScript API and loading entries
are separate public interfaces.

When creating multiple contexts, call `prepareModules(wasmBytes)` once and pass
its result as `options.modules`. It synchronously checks the size cap and SIMD
support, then retains compiled code. Each context still creates independent
memory and expands its own key. The frozen result can be shared across factories;
source bytes can subsequently be released or changed. Preparation requires
WebAssembly and does not retain context memory or keys.

Supply the optional `ctrSimd` binary alongside the scalar binaries to accelerate CTR, GCM and CCM. Setup validates it once and selects scalar Wasm when SIMD is unavailable; `aes.simd` reports the selection. CTR chunks below 256 bytes or crossing a counter-field/low-word boundary use the scalar AES core. The SIMD loop processes eight blocks together, with scalar prefixes and tails. The same binary includes SIMD GHASH for GCM authentication. Optional `inverseSimd` independently accelerates CBC decryption in batches of eight blocks; ciphertexts below 256 bytes and incomplete batches use scalar inverse AES. Either accelerator sets `aes.simd`; each is validated independently at setup and requires the scalar modules (`ghash` only when GCM is enabled).

All inputs and outputs are `Uint8Array`. Encode strings in the caller. Setup copies and expands the key, allocates fixed memory and prepares lookup tables. Successful cipher calls allocate no data buffers, never grow memory and return the number of bytes written. Bounded input and output copies may create temporary views over existing buffers. Arbitrary external input/output overlap is supported. `capacity` bounds plaintext/CTR length; CBC padding and GCM tags have separate reserved space. AAD and nonstandard GCM IVs are processed in chunks.

AES uses one fixed 64 KiB page with `gcm: false`, or two pages with GCM enabled (the default), independently of `capacity` and SIMD selection. With GCM disabled, omit `modules.ghash`; GCM calls throw. XTS always uses one page. Both backends process large messages through a 53,248-byte in-place window; the JavaScript heap remains a power of two for its handwritten asm.js integer core, which also runs as ordinary ES5. ChaCha/XChaCha and Salsa/XSalsa each use one fixed page, including their Poly1305 modes, in both backends at any capacity.

The AES layout reserves bytes 0..8703 for lookup tables, 8704..9791 for keys and mode state, and 9792..11711 for shared SIMD key bitplanes. The payload begins at 11712. GCM's 65,536-byte GHASH table occupies page two. Chunked decryption checks GCM authentication or CBC padding before writing output. CCM decrypts and computes its MAC together, writes each chunk to output, and verifies the tag before returning.

Rebuild the binaries with the matching JavaScript wrapper, exports and memory limits. The bulk-performance acceptance gate is still open; see the [experiment notes](bench/experiments.md) for the AES and stream-cipher transfer costs.

CTR uses a 16-byte counter and an optional counter width of 1–128 bits. CBC uses a 16-byte IV and PKCS#7 padding. GCM accepts additional authenticated data and WebCrypto tag lengths, with 128-bit tags by default. See [the typed API](src/index.d.ts) for output sizes and error behavior. Keys, counters, nonces and IVs remain unchanged unless aliased by output.

Use a unique GCM/CTR nonce for each message under a key; use an unpredictable CBC IV. CBC provides no authentication. AES uses secret-dependent lookup tables, so it does not provide constant-time timing guarantees. This initial implementation has automated cross-checks, but has not undergone independent cryptographic review.

`createChaCha20(keyBytes, options)` accepts a 32-byte key and the same backend/capacity options, with `modules: { chacha: moduleBytes, chachaSimd: optionalBytes }`. Its `xor(nonce, input, output, counter)` implements raw IETF ChaCha20 with a 12-byte nonce and a 32-bit counter, defaulting to zero; counter overflow is rejected. `encrypt(nonce, input, output, aad)` appends a 16-byte Poly1305 tag, and `decrypt(...)` authenticates before writing plaintext, returning `-1` on failure. Use a unique nonce per key; do not reuse a key/nonce between raw stream and AEAD calls. Call `destroy()` to erase the context.

The combined scalar ChaCha20/Poly1305 module is 3786 bytes. Its single 64 KiB page holds 256 bytes of state and a reusable 65,280-byte payload window. Large messages and AAD carry their counter and authenticator state between windows; `capacity` is a logical input limit and does not increase memory. The ES5 implementation uses exact 13-bit limb arithmetic without BigInt or generated C-to-JS code. Its tests use [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439), Node native crypto, and an independent integer-polynomial oracle. SubtleCrypto comparisons run when the engine supports ChaCha20-Poly1305; unsupported engines still check Node-generated vectors in the browser.

The optional 3952-byte `chacha-simd.wasm` processes four blocks at once and shares scalar Poly1305. Setup validates it once; unsupported or invalid bytes select scalar Wasm. `context.simd` reports selection. Inputs below 256 bytes use scalar, including per-message authentication-key generation. Repeated bulk browser comparisons exceeded the 20% retention gate for both raw stream and AEAD calls; results remain dependent on engine, size and host load.

`createXChaCha20(keyBytes, options)` provides the same operations with **24-byte nonces**, using the same binaries, options and fixed memory. It implements the [XChaCha construction](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03); raw `xor` accepts a 32-bit counter and rejects wrap. Each call derives its subkey from the original key; `destroy()` erases both. Tests include published vectors, an independent HChaCha permutation followed by Node crypto, and browser cross-checks. Node and SubtleCrypto do not supply a direct XChaCha oracle in the tested engines.

## Additional ciphers

`createSalsa20(key, options)` accepts a 32-byte key and 8-byte nonces;
`createXSalsa20(key, options)` accepts a 32-byte key and 24-byte nonces.
Both expose `xor(nonce, input, output, counterLow?, counterHigh?)` with an unsigned
64-bit block counter expressed as two 32-bit words. XSalsa also exposes
`encrypt(nonce, input, output)` and `decrypt(nonce, input, output)` compatible
with NaCl/libsodium secretbox: the 16-byte tag is **prepended**, and there is no AAD.
Provide `modules: { salsa }` for Wasm. The scalar Salsa/Poly1305 core is 3982 bytes.
Optional `salsaSimd` bytes (3285 bytes) select a four-block stream accelerator during setup;
unsupported SIMD falls back to scalar. Small calls and batch tails remain scalar.
Both backends use one fixed 64 KiB page: 256 bytes of state, 32 bytes of
secretbox key scratch, a 65,216-byte payload window and 32 bytes of tail space.
Secretbox authenticates ciphertext in chunks before writing any plaintext.
The scalar and SIMD ChaCha/Salsa binaries enforce a one-page memory maximum.

AES contexts additionally expose `kwWrap`/`kwUnwrap` (RFC 3394),
`kwpWrap`/`kwpUnwrap` (RFC 5649), and `ccmEncrypt`/`ccmDecrypt` (RFC 3610).
KW requires at least 16 input bytes in multiples of eight; KWP accepts any
nonempty input. Both are bounded by `aes.wrapCapacity = min(capacity, 53240)`;
wrapped inputs are at most 53,248 bytes. Unwrap destinations reserve ciphertext length minus eight;
the returned length excludes KWP padding. CCM accepts 7..13-byte nonces and
32..128-bit tags in increments of 16 bits; ciphertext is followed by its tag.
KW/KWP integrity failures return -1 and leave caller output untouched.
`ccmDecrypt` returns the plaintext length on success and throws on authentication
failure, including a truncated tag. Use its output only after the call succeeds;
on failure, discard the output, which may contain unauthenticated plaintext.
This follows the caller-discard policy of [OpenSSL's AEAD interface](https://docs.openssl.org/3.0/man3/EVP_EncryptInit/#aead-interface).
CCM uses one decryption pass with fixed working memory; failed output is neither
restored nor cleared.

`createAESXTS(key, options)` is a separate storage cipher using
`modules: { aes, inverse, forwardSimd?, inverseSimd? }`. Optional `forwardSimd`
uses `forward-simd.wasm` for encryption; `inverseSimd` reuses CBC's accelerator
for decryption. Setup validates each independently and falls back to scalar AES.
Bodies below 256 bytes, incomplete batches and ciphertext stealing use scalar AES.
Keys are 32 or 64 bytes: distinct data and tweak
keys concatenated. `encrypt(tweak, input, output)` and `decrypt` accept a raw
16-byte tweak and 16 bytes through 16 MiB per data unit, with ciphertext stealing
for partial final blocks. The caller encodes the storage identifier. XTS provides
confidentiality without authentication; it is not a general message AEAD.

All new contexts retain the same synchronous setup, fixed capacity, caller
outputs, overlap support and destruction rules. See [the typed API](src/index.d.ts)
for exact length requirements. CCM and XTS are checked against Node/OpenSSL;
KW also against SubtleCrypto. Salsa/secretbox use published vectors and an
independent permutation/BigInt authenticator oracle because these native APIs
do not expose Salsa. Browser tests repeat the same vectors on both backends.

## Development

New algorithms must fit all per-context linear memory in one fixed 64 KiB page, independent of message capacity, including the JavaScript fallback. Reuse bounded windows for larger inputs. Additional pages require a separate explicit decision and documented justification; GCM's second page for GHASH tables is the existing exception.

Provide Clang/LLD, Binaryen `wasm-opt`, WABT (`wasm2wat`, `wasm-validate`), Python and Node. Set `CRYPTO4K_BUILD_DIR` to a directory on a RAM disk. Tool locations can be supplied with `CLANG`, `WASM_OPT`, `WASM2WAT` and `WASM_VALIDATE`; nothing is installed into external tool directories.

From a source checkout, `npm run package` rebuilds and audits all Wasm modules,
validates the ES5 bundle, stages a complete package under `CRYPTO4K_BUILD_DIR`,
and writes the tarball to its `release` subdirectory. Set `TERSER` and `ACORN`
to the installed development module entries. `npm run test:package` installs
that tarball into scratch and checks each format, algorithm entry, declarations,
browser loading and CSP behavior. It inspects consumer bundles to verify that
unused algorithms and payloads contribute no output. It also uses `TSC`,
`ESBUILD`, `PLAYWRIGHT` and the browser
selection described below. Direct `npm pack` from the source checkout rejects
missing generated artifacts. Generated package files and reports remain untracked.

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

Feature tuning remains open. `tools/build.py --features=simd128,bulk-memory,sign-ext` explicitly enables those extensions in Clang and Binaryen; `--help` lists the supported switches. Selecting `simd128` also builds `ctr-simd.wasm`, `forward-simd.wasm`, `inverse-simd.wasm`, `chacha-simd.wasm` and `salsa-simd.wasm`; all scalar binaries are built with SIMD disabled and audited for scalar instructions. Omit that feature for a scalar-only build. Other compiler defaults still apply. Use a separate `--out` directory on the RAM disk for each variant. Auto-vectorization stays disabled: SIMD uses explicit `wasm_simd128.h` intrinsics. Feature flags alone are not evidence of a speedup.

For benchmarks, set `AWASM_NOBLE` to the compiled reference's `wasm.js` and optionally `NOBLE_CIPHERS` to its AES entry. The default noble source is in `references/`. Results stay in the build directory. Benchmarks compare warmed public APIs, reuse caller outputs where supported, and state that crypto-4k retains expanded keys. Set `BENCH_GATE=1` to require a stable win for every selected comparison. `BENCH_VARIANT_GATE=1` requires a SIMD build and at least a 20% gain over scalar Wasm for measured CTR/GCM and SIMD CBC decryption inputs of 4 KiB or more. Do not generalize results across CPUs, engines, sizes or key reuse patterns. SIMD retention is supported by repeated bulk Chromium measurements; some sizes and engines still produce inconclusive samples. The overall performance gate remains open, particularly CBC encryption and JavaScript CTR cases near parity with references. See [the experiment notes](bench/experiments.md) for retained and rejected candidates.

Run benchmarks serially on an idle host; CPU affinity can reduce migration but cannot eliminate host interference. Each comparison uses adjacent samples with alternating order, after warmup. Gates use the lower bound of a bootstrap 95% interval for the median paired speed ratio. They reject fewer than nine pairs, ratio interquartile spread above 10%, or either timing spread above 15%. Stable samples alone cannot rule out systematic host interference. Noisy results are inconclusive: retain them in scratch, lengthen samples and repeat in fresh processes. Require repeatable gains before keeping a variant. `BENCH_SAMPLES` (default 15) and `BENCH_MS` (default 100) control sampling; raw pairs and uncertainty are saved with each report.

Set `BENCH_KEY_BITS` to 128, 192 or 256 (default) in either benchmark. `BENCH_SIZES`, `BENCH_MODES` and `BENCH_DIRECTIONS` accept comma-separated lists. Keep `BENCH_CAPACITY` fixed across repeats: it defaults to the largest input, and capacity affects output copying. `BENCH_COMPARE=wasmVsScalar` isolates variant measurements from allocating reference APIs; omit it to compare against both references too. Tune mode, direction, counter width and key length independently. Additional binaries may trade total download size and setup cost for larger hot loops within each module's cap. Keep whole block loops in Wasm and select variants during explicit context setup. Measure complete public calls as well as kernels; copies, authentication and key setup can erase a kernel-level gain.

Benchmarks default to deterministic pseudorandom data; `BENCH_PATTERN=repeat` selects the former repeated-byte fixture. Reports include reference versions and entry hashes. Optional awasm streaming, asmCrypto, and StableLib comparisons and their setup policies are described in [the reference guide](bench/README.md).

`tools/bundle.mjs` creates an ES5 browser bundle and checks syntax using external `TERSER` and `ACORN` module paths, preserving the integer backend’s `"use asm"` directive. `test/browser.mjs` uses external `PLAYWRIGHT` and `CHROMIUM` paths to check real browser execution against SubtleCrypto. Browser tests and benchmarks also accept `BROWSER_ENGINE=firefox` or `webkit` with `BROWSER_EXECUTABLE`; see the [reference guide](bench/README.md) for scalar reference builds, kernel diagnostics and host-idle polling. Type-check `test/types.ts` with TypeScript using `--noEmit --strict --target es5 --lib es5,es2015.core,dom`. Async code exists only in development tools and independent WebCrypto tests.

Keep source and concise maintenance notes tracked; keep generated binaries, reference libraries, machine details and raw measurements untracked. Continue AES optimization alongside ChaCha20/Poly1305; evaluate legacy 3DES interoperability separately. Additional module splits and SIMD require a repeatable improvement of at least 20% in the public operation. Every SIMD variant must include a scalar fallback selected during synchronous setup. Both variants must pass the same 4096-byte and stack checks.
