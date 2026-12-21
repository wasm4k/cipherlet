# Cipherlet

Synchronous AES, ChaCha20/XChaCha20 and Salsa20/XSalsa20 with authenticated
modes, freestanding Wasm kernels and optional handwritten ES5 JavaScript
backends. Every packaged Wasm binary is at most 4096 bytes. The package has no runtime
dependencies or installation hooks.

The latest public release is `0.1.0` on npm's `latest` tag. This checkout
prepares `0.2.0-rc.0` for the `next` tag. Pin the release you deploy:

```sh
npm install --save-exact cipherlet@0.1.0
```

For local review of the prerelease candidate, install
`./cipherlet-0.2.0-rc.0.tgz` instead.
Import the algorithm, backend and binary payloads you use. Each entry has
separate CommonJS and native, tree-shakable ESM files with TypeScript declarations.
There is no aggregate package-root entry.

This ESM example uses the browser's random-number generator for a fresh example
key and nonce. The cipher operations themselves do not use WebCrypto.

```js
import { createChaCha20 } from 'cipherlet/chacha20';
import { chachaWasm } from 'cipherlet/chacha-wasm';
import chacha from 'cipherlet/bytes/chacha';

var keyBytes = crypto.getRandomValues(new Uint8Array(32));
var nonceBytes = crypto.getRandomValues(new Uint8Array(12));
var plaintextBytes = new Uint8Array([1, 2, 3]);
var aadBytes = new Uint8Array([4, 5]);
var ciphertextOutput = new Uint8Array(plaintextBytes.length + 16);
var plaintextOutput = new Uint8Array(plaintextBytes.length);
var cipher = createChaCha20(keyBytes, {
  backend: chachaWasm,
  modules: { chacha: chacha },
  capacity: 65536
});
try {
  var written = cipher.encrypt(nonceBytes, plaintextBytes, ciphertextOutput, aadBytes);
  // The 16-byte authentication tag follows the ciphertext.
  var opened = cipher.decrypt(nonceBytes, ciphertextOutput.subarray(0, written), plaintextOutput, aadBytes);
  if (opened === -1) throw new Error('Authentication failed');
  // Use plaintextOutput only after a successful return.
} finally {
  cipher.destroy();
}
```

This imports no JavaScript cipher core, AES or Salsa. For JavaScript execution,
import `chachaJS` from `cipherlet/chacha-js` and pass `backend: chachaJS` with no
modules. JavaScript execution imports no Wasm adapter or binary. Applications
that want automatic selection explicitly import both backends and choose one
during setup; no backend is selected or loaded implicitly.

CommonJS exposes the same names:

```js
var randomFillSync = require('node:crypto').randomFillSync;
var createChaCha20 = require('cipherlet/chacha20').createChaCha20;
var chachaJS = require('cipherlet/chacha-js').chachaJS;
var keyBytes = randomFillSync(new Uint8Array(32));
var cipher = createChaCha20(keyBytes, { backend: chachaJS });
// Call encrypt/decrypt with the same arguments as in the ESM example.
cipher.destroy();
```

See the [usage examples](docs/usage.md) for AES-GCM, SIMD, shared compiled
modules, raw Wasm files and browser loading under CSP. The [release notes](CHANGELOG.md)
describe this release. Public JavaScript APIs may change during the 0.x series;
review the release notes when upgrading.

See [current performance](docs/performance.md) for comparisons with noble-ciphers,
awasm-noble, Node/OpenSSL, libsodium and browser SubtleCrypto. Publication builds
also include `PERFORMANCE.md` with measurements and binary hashes from that release's CI run.

| Algorithm entry | Factory | Backend entries and exports |
| --- | --- | --- |
| `cipherlet/aes` | `createAES` | `aes-wasm`: `aesWasm`; `aes-js`: `aesJS` |
| `cipherlet/aes-xts` | `createAESXTS` | `aes-wasm`: `aesWasm`; `aes-js`: `aesJS` |
| `cipherlet/chacha20` | `createChaCha20` | `chacha-wasm`: `chachaWasm`; `chacha-js`: `chachaJS` |
| `cipherlet/xchacha20` | `createXChaCha20` | `chacha-wasm`: `chachaWasm`; `chacha-js`: `chachaJS` |
| `cipherlet/salsa20` | `createSalsa20` | `salsa-wasm`: `salsaWasm`; `salsa-js`: `salsaJS` |
| `cipherlet/xsalsa20` | `createXSalsa20` | `salsa-wasm`: `salsaWasm`; `salsa-js`: `salsaJS` |

Backend entries also use the `cipherlet/` prefix. Shared cipher operations are
reused across backends. The `aes` context includes CTR, CBC, GCM, CCM, KW and KWP;
XTS has a separate context. Backend objects are supplied by this exact package
release; their callable implementation is private.

Every `cipherlet/bytes/<name>` entry decodes embedded base64 synchronously and
exports a `Uint8Array`: a default export in ESM, the array itself in CommonJS.
Decoding requires neither `Buffer` nor `atob`. Treat the shared arrays as
read-only. Importing code or bytes does not compile Wasm, allocate context
memory or initialize keys. Unused ESM entries and payloads can be removed by
bundlers.

| General context | Required `modules` fields | Optional SIMD fields |
| --- | --- | --- |
| AES | `aes`, `inverse`, `ctr`, `ghash` (omit `ghash` with `gcm: false`) | `ctrSimd`, `inverseSimd` |
| AES-XTS | `aes`, `inverse` | `forwardSimd`, `inverseSimd` |
| ChaCha20/XChaCha20 | `chacha` | `chachaSimd` |
| Salsa20/XSalsa20 | `salsa` | `salsaSimd` |

If a Wasm session only encrypts or only decrypts, use
[`createAESCipher` or `createAESDecipher`](docs/usage.md#one-mode-and-direction).
Pass `{ modules: { kernel, kernelSimd } }` when a standalone SIMD kernel is
available. `kernel` is the scalar fallback. CTR and GCM each have standalone
scalar and SIMD choices. CCM uses `aes.wasm` and scalar `aes-ctr.wasm`, with
optional `aes-ctr-simd.wasm`. GCM uses two fixed pages; other listed kernels use one. CBC
encryption and key wrapping use `aes.wasm`. CBC decryption and key unwrapping
use `aes-inverse.wasm`. XTS sessions use directional scalar modules
`aes-xts-forward.wasm` and `aes-xts-decrypt.wasm`. ChaCha and Salsa kernels each
include extended-nonce derivation and Poly1305 where applicable.

Binary entry names match fields, using hyphens for SIMD, for example
`cipherlet/bytes/chacha-simd`. Optional SIMD in the general AES context is
checked synchronously during setup and falls back to scalar Wasm when unsupported.
Mode-specific AES kernels, ChaCha and Salsa accept scalar kernels with optional
SIMD accelerators. Setup selects the scalar kernel synchronously when SIMD is
unavailable. `context.simd` reports whether a SIMD kernel was selected.

For multiple independent key contexts, import `prepareModules` from
`cipherlet/prepare`, call it once with the binary set, and pass the returned
set as `options.modules`. It retains compiled module code, not memory or
keys. Prepared handles can cross CommonJS and ESM copies in the same JavaScript
realm; use matching adapters and Wasm binaries from the same release. Raw byte
arrays work with either format.

The 4096-byte Wasm limit is a build and package invariant. Runtime setup does
not reject caller-supplied modules by size. Custom binaries and prepared handles
must use the matching private ABI and fixed-memory contract. Oversized, modified,
or mismatched modules are unsupported and have undefined behavior.

In this checkout, Wasm factories also accept `options.instances` in place of
`modules`. The application can choose an exact kernel set from its own pool and
return it after `destroy()`. The library does not track instance or memory
ownership; reusing a memory while a context is live is undefined behavior. See
[caller-owned Wasm instances](docs/usage.md#caller-owned-wasm-instances) for
the contract. This option is not in the published 0.1.0 package.

Raw assets are available as `cipherlet/wasm/<name>.wasm`. Node applications can
resolve them with `require.resolve('cipherlet/wasm/chacha.wasm')` and read them
with their own loader. Browser applications can serve the files and load bytes
before synchronous setup. Without a bundler, import `dist/esm/<entry>.mjs` by
URL. The library performs no I/O and uses no promises, workers or pools.

A Content Security Policy must allow Wasm compilation, for example with
`script-src 'self' 'wasm-unsafe-eval'`, for either embedded bytes or raw assets.
Base64 decoding does not require `eval`. If policy prohibits Wasm, import the
JavaScript backend. See the [CSP Wasm integration](https://www.w3.org/TR/CSP3/#wasm-integration).

Use the adapter and all scalar/SIMD binaries from the **same exact package
version**. The kernel ABI and backend interface are private and may change in
any release, including patches. Mixing releases or calling kernels directly
is unsupported. Upgrade cached assets together with versioned URLs; runtime
validation does not identify a binary's package version.

All inputs and outputs are `Uint8Array`. Callers encode strings, generate keys
and nonces, and allocate outputs. Setup copies the key. Operations return the
number of bytes written and support overlapping input/output arrays. Call
`destroy()` to erase private context memory and disable further operations.
It does not erase caller-owned key, input or output arrays.
The default `capacity` is 65536 bytes; larger capacities reuse bounded windows.
Every context uses one fixed 64 KiB page, except AES with GCM enabled (the
default), which uses two. `gcm: false` selects one page and disables GCM.

AES accepts 16-, 24- or 32-byte keys. CTR uses a 16-byte counter and a counter
width of 1–128 bits. CBC uses PKCS#7 padding and needs
`(Math.floor(input.length / 16) + 1) * 16` output bytes for encryption; reserve
ciphertext length for decryption. GCM appends its tag, 16 bytes by default.
GCM authentication and CBC padding are checked before writing plaintext;
failures return `-1` with output untouched. KW/KWP have the same failure rule.

CCM accepts 7–13-byte nonces and 32–128-bit tags in steps of 16. The one-shot
`ccmDecrypt` call writes output while verifying authentication. **It throws
on authentication failure, and its output may contain unauthenticated
plaintext.** Use that output only after a successful return; discard it on
failure, following [OpenSSL EVP's authentication rule](https://docs.openssl.org/3.0/man3/EVP_EncryptInit/#aead-interface).
This API does not restore or clear caller output on failure, including aliased
input; it does not reproduce OpenSSL's CCM output-clearing behavior.
KW/KWP input is bounded by `context.wrapCapacity`, at most 53240 bytes.
XTS accepts distinct key pairs of 32 or 64 bytes total, a 16-byte tweak and
16 bytes through 16 MiB per data unit, with ciphertext stealing.

ChaCha20 and XChaCha20 accept 32-byte keys and 12- or 24-byte nonces respectively.
Their `encrypt`/`decrypt` methods use Poly1305 with an appended 16-byte tag and
optional AAD. Raw `xor` has a 32-bit block counter and rejects wrap. Salsa20
uses 8-byte nonces; XSalsa20 uses 24-byte nonces. Both have a 64-bit block
counter passed as two 32-bit words. XSalsa20 `encrypt`/`decrypt` implement
NaCl/libsodium secretbox with a **prepended** 16-byte tag and no AAD. These
Poly1305 decryptors authenticate before writing plaintext and return `-1`
with output untouched on failure.

Use unique nonces/counters under each key and unpredictable CBC IVs. Do not
reuse a key/nonce pair between raw stream and authenticated operations. Raw
CTR, CBC, XTS and stream XOR provide no authentication. AES uses
secret-dependent lookup tables and makes no constant-time guarantee. This
release has automated cross-checks but has not had an independent
cryptographic review. See the [security policy](SECURITY.md) for reporting.
The declarations supplied with each entry document
output sizes and error behavior in detail.

Compatibility depends on both the runtime and the module loader:

| Layer | Required features |
| --- | --- |
| JavaScript backend and embedded-byte decoder | ES5, `ArrayBuffer`, `Uint8Array`/`Uint32Array` with `set`/`subarray`, and a little-endian host. `Math.imul` and typed-array `fill` have fallbacks. |
| Scalar Wasm backend | The above plus WebAssembly MVP and synchronous `Module`, `Instance` and `Memory` constructors. CSP must permit Wasm compilation. |
| Optional SIMD | Fixed-width SIMD128. Optional accelerators are checked during synchronous setup and select their supplied scalar kernels when unsupported. |
| Module loading | CommonJS or a bundler for the ES5 files; native ESM support for `.mjs` files. Browsers need resolved URLs or a bundler/import map for bare package names. |
| Node package paths | Node 14.19+ on the 14.x line, or Node 16.9+. The raw-Wasm export uses a [subpath pattern trailer](https://nodejs.org/api/packages.html#subpath-patterns). |

`atob` is optional, and `Buffer` is not required. Byte entries use native `atob`
when present and otherwise decode directly into `Uint8Array` with ES5 arithmetic.
Decoding runs once when the selected byte entry is evaluated. Neither path uses
`eval`, promises or Wasm compilation. JS cipher operations also require no
WebCrypto, `BigInt`, DOM or network APIs.

The build validates scalar binaries with post-MVP extensions disabled; SIMD
binaries enable only SIMD128. These are feature requirements, not a claim that
every historical browser version has been tested. Native ESM and CSP support
can impose a newer browser requirement than the scalar Wasm engine itself.
The JavaScript AES core preserves its `"use asm"` directive; further bundling may rewrite it.
See [LICENSE](LICENSE), [NOTICE](NOTICE) and the included license texts for
licensing and attribution.

Source and ordinary bug reports are hosted at
[wasm4k/cipherlet](https://github.com/wasm4k/cipherlet) and its
[issue tracker](https://github.com/wasm4k/cipherlet/issues).
