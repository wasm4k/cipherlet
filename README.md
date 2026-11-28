# crypto-4k

Synchronous AES-CTR, AES-CBC and AES-GCM, with freestanding Wasm cores and a handwritten ES5 JavaScript fallback. AES-128, AES-192 and AES-256 are supported. Every Wasm module must fit in **4096 bytes**, including its data and metadata.

```js
var createAES = require('crypto-4k').createAES;
var aes = createAES(keyBytes, {
  backend: 'wasm',
  modules: wasmBytes, // { aes, inverse, ctr, ghash }: Uint8Array build artifacts
  capacity: 65536
});
var length = aes.gcmEncrypt(nonceBytes, plaintextBytes, outputBytes, aadBytes);
// outputBytes[0..length) contains ciphertext followed by the tag.
var opened = aes.gcmDecrypt(nonceBytes, ciphertextAndTag, plaintextOutput, aadBytes);
// opened === -1 means authentication failed; plaintextOutput is untouched.
aes.destroy();
```

Load the module bytes before calling `createAES`; compilation and instantiation use synchronous constructors. The library performs no I/O. Use `backend: 'js'` for the fallback. The default `auto` selects Wasm when supplied and available, otherwise JavaScript. There are no workers, pools, promises or implicit cryptographic initialization.

All inputs and outputs are `Uint8Array`. Encode strings in the caller. Setup copies and expands the key, allocates fixed memory and prepares lookup tables. Successful cipher calls allocate no buffers or views, never grow memory and return the number of bytes written. Arbitrary external input/output overlap is supported. `capacity` bounds plaintext/CTR length; CBC padding and GCM tags have separate reserved space. AAD and nonstandard GCM IVs are processed in chunks.

Wasm reserves 74,816 bytes for tables and state; JavaScript uses 1,385,536 bytes for larger lookup tables. Add capacity and 16 bytes, then round up to 64 KiB for the fixed buffer size. These memory costs are separate from the binary-size cap.

CTR uses a 16-byte counter and an optional counter width of 1–128 bits. CBC uses a 16-byte IV and PKCS#7 padding. GCM accepts additional authenticated data and WebCrypto tag lengths, with 128-bit tags by default. See [the typed API](src/index.d.ts) for output sizes and error behavior. Keys, counters, nonces and IVs remain unchanged unless aliased by output.

Use a unique GCM/CTR nonce for each message under a key; use an unpredictable CBC IV. CBC provides no authentication. AES uses secret-dependent lookup tables, so it does not provide constant-time timing guarantees. This initial implementation has automated cross-checks, but has not undergone independent cryptographic review.

## Development

Provide Clang/LLD, Binaryen `wasm-opt`, WABT (`wasm2wat`, `wasm-validate`), Python and Node. Set `CRYPTO4K_BUILD_DIR` to a directory on a RAM disk. Tool locations can be supplied with `CLANG`, `WASM_OPT`, `WASM2WAT` and `WASM_VALIDATE`; nothing is installed into external tool directories.

```sh
python3 tools/build.py
node test/aes.mjs
node test/runtime.mjs
node bench/aes.mjs
```

The build rejects oversized modules, function imports, start functions, stack-pointer accesses and memory growth. `--stack-first`, a zero stack size and a zero global base remove Clang's reserved prefix. The only import is fixed memory shared by the modules. Initialization is explicit; scalar state resides in Wasm locals. The 4096-byte limit is a project compatibility constraint; [Chromium raised its original synchronous compilation limit in 2023](https://chromium.googlesource.com/chromium/src/+/d1a1a8fdd9b28feaf5d3accc0578092444a1083e).

Feature tuning remains open. `tools/build.py --features=simd128,bulk-memory,sign-ext` explicitly enables those extensions in Clang and Binaryen; `--help` lists the supported switches. Compiler defaults still apply. Use a separate `--out` directory on the RAM disk for each variant. Auto-vectorization stays disabled: SIMD experiments should use explicit `wasm_simd128.h` intrinsics and verify the emitted instructions. Feature flags alone are not evidence of a speedup.

For benchmarks, set `AWASM_NOBLE` to the compiled reference's `wasm.js` and optionally `NOBLE_CIPHERS` to its AES entry. The default noble source is in `references/`. Results stay in the build directory. Benchmarks compare warmed public APIs, reuse caller outputs where supported, and state that crypto-4k retains expanded keys. Set `BENCH_GATE=1` to fail on any measured regression. Do not generalize results across CPUs, engines, sizes or key reuse patterns. The initial performance gate remains open: several bulk cases are near parity or slower than their references, especially Wasm in Chromium.

Set `BENCH_KEY_BITS` to 128, 192 or 256 (default) in either benchmark. Tune mode, direction, counter width and key length independently. Additional binaries may trade total download size and setup cost for larger hot loops within each module's cap. Keep whole block loops in Wasm and select variants during explicit context setup. Measure complete public calls as well as kernels; copies, authentication and key setup can erase a kernel-level gain.

`tools/bundle.mjs` creates an ES5 browser bundle and checks syntax using external `ESBUILD`, `TERSER` and `ACORN` module paths. `test/browser.mjs` uses external `PLAYWRIGHT` and `CHROMIUM` paths to check real browser execution against SubtleCrypto. `bench/browser.mjs` adds the same reference comparisons inside Chromium. Type-check `test/types.ts` with TypeScript using `--noEmit --strict --target es5 --lib es5,es2015.core,dom`. Async code exists only in development tools and independent WebCrypto tests.

Keep source and concise maintenance notes tracked; keep generated binaries, reference libraries, machine details and raw measurements untracked. Add ChaCha20/Poly1305 after the AES correctness and throughput gates are stable, then evaluate legacy 3DES interoperability separately. SIMD changes require a repeatable improvement above 25% in the public operation and must pass the same 4096-byte and stack checks.
