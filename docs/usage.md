# Usage examples

Install the exact release shown in the [README](../README.md). Each example
selects its algorithm and backend explicitly. ESM examples use browser
`crypto.getRandomValues` to create fresh example keys; applications supply
their own keys and unique nonces. Run them through a bundler or an import map
that resolves the `cipherlet/` package paths. Caller-provided inputs and outputs
are `Uint8Array` values.

AES-GCM with scalar Wasm uses the AES, inverse, CTR and GHASH binaries. This
example encrypts and decrypts in the same caller-owned packet. The plaintext
view leaves room for the default 16-byte tag at the end of the packet:

```js
import { createAES } from 'cipherlet/aes';
import { aesWasm } from 'cipherlet/aes-wasm';
import aes from 'cipherlet/bytes/aes';
import inverse from 'cipherlet/bytes/inverse';
import ctr from 'cipherlet/bytes/ctr';
import ghash from 'cipherlet/bytes/ghash';

var key = crypto.getRandomValues(new Uint8Array(32));
var nonce = crypto.getRandomValues(new Uint8Array(12));
var packet = new Uint8Array(3 + 16);
var plaintext = packet.subarray(0, 3);
plaintext.set([1, 2, 3]);
var aad = new Uint8Array([4, 5]);
var cipher = createAES(key, {
  backend: aesWasm,
  modules: { aes: aes, inverse: inverse, ctr: ctr, ghash: ghash }
});
try {
  cipher.gcmEncrypt(nonce, plaintext, packet, aad);
  // packet now holds the ciphertext followed by its tag.
  var plainLength = cipher.gcmDecrypt(nonce, packet, plaintext, aad);
  if (plainLength === -1) throw new Error('Authentication failed');
  // plaintext now holds the authenticated message.
} finally {
  cipher.destroy();
}
```

Once the context is ready, operations allocate no new data buffers. Both
backends still copy the payload into and out of a private work window.
Some lengths use temporary typed-array views over existing buffers. For
fixed-size packets, reuse the caller’s packet and plaintext view with a fresh
nonce for each encryption.

For AES without GCM, pass `gcm: false` and omit `ghash`; the context then uses
one fixed 64 KiB page. Its GCM methods throw. A GCM-enabled context uses two
pages. Message capacity controls accepted input length, not private memory size.

The JavaScript backend uses the same cipher API. This CommonJS example runs
in Node and imports only the JavaScript implementation:

```js
var randomFillSync = require('node:crypto').randomFillSync;
var createChaCha20 = require('cipherlet/chacha20').createChaCha20;
var chachaJS = require('cipherlet/chacha-js').chachaJS;

var key = randomFillSync(new Uint8Array(32));
var nonce = randomFillSync(new Uint8Array(12));
var input = new Uint8Array([1, 2, 3]);
var sealed = new Uint8Array(input.length + 16);
var opened = new Uint8Array(input.length);
var cipher = createChaCha20(key, { backend: chachaJS });
try {
  var length = cipher.encrypt(nonce, input, sealed);
  var plainLength = cipher.decrypt(nonce, sealed.subarray(0, length), opened);
  if (plainLength === -1) throw new Error('Authentication failed');
} finally {
  cipher.destroy();
}
```

To reuse compiled code across keys, prepare the kernel you intend to select.
Preparation compiles synchronously and retains code without retaining keys or
context memory. Each context still owns its state. ChaCha selects its optional
SIMD accelerator when supported and otherwise uses the supplied scalar kernel.
Salsa keeps its scalar kernel for setup, short inputs, tails and hosts that
cannot use its optional accelerator:

```js
import { createChaCha20 } from 'cipherlet/chacha20';
import { chachaWasm } from 'cipherlet/chacha-wasm';
import { prepareModules } from 'cipherlet/prepare';
import chacha from 'cipherlet/bytes/chacha';
import chachaSimd from 'cipherlet/bytes/chacha-simd';

var modules = prepareModules({ chacha: chacha, chachaSimd: chachaSimd });
var keyA = crypto.getRandomValues(new Uint8Array(32));
var keyB = crypto.getRandomValues(new Uint8Array(32));
var first = createChaCha20(keyA, { backend: chachaWasm, modules: modules });
var second;
try {
  second = createChaCha20(keyB, { backend: chachaWasm, modules: modules });
  // Use each context's encrypt/decrypt methods with its own nonce and outputs.
  // first.simd and second.simd report the selected kernel.
} finally {
  first.destroy();
  if (second) second.destroy();
}
```

Prepared handles may be passed between CommonJS and ESM copies in the same
JavaScript realm; use modules and adapters from the same release. Raw byte
arrays work with either format. Importing optional SIMD is the caller's choice;
omit its entry and field for scalar-only execution. No JavaScript fallback is
imported by a Wasm backend.

### One mode and direction

`cipherlet/aes-wasm-session` exposes `createAESCipher(mode, key, options)` and
`createAESDecipher(mode, key, options)`. Each has one message method, `encrypt`
or `decrypt`, with the same arguments, output sizing and error behavior as
the corresponding AES operation. Wrap and unwrap take no IV. Each call processes
a complete message; the session can process another message with the same key.
GCM decryption authenticates before it writes plaintext.

```js
import { createAESCipher } from 'cipherlet/aes-wasm-session';
import aesCtrSimd from 'cipherlet/bytes/aes-ctr-simd';
import aesCtr from 'cipherlet/bytes/aes-ctr';

var cipher = createAESCipher('ctr', key, {
  modules: { kernel: aesCtr, kernelSimd: aesCtrSimd }
});
try {
  cipher.encrypt(counter, plaintext, output);
} finally {
  cipher.destroy();
}
```

For a mode that has a standalone kernel, pass `{ modules: { kernel } }` instead
of the split module map for scalar Wasm. Include an optional SIMD accelerator
as `kernelSimd` beside the required scalar `kernel`. Setup selects
the scalar module synchronously when the host cannot use SIMD. Import the
matching entries from `cipherlet/bytes/<name>`:

| Operation | Required scalar kernels | Optional SIMD | Pages |
| --- | --- | --- | ---: |
| CTR, either direction | `aes-ctr` | `aes-ctr-simd` | 1 |
| CCM, either direction | `aes` + `aes-ctr` | `aes-ctr-simd` | 1 |
| GCM, either direction | `aes-gcm` | `aes-gcm-simd` | 2 |
| CBC encrypt; KW/KWP wrap | `aes` | None | 1 |
| CBC decrypt | `aes-inverse` | `inverse-simd` | 1 |
| KW/KWP unwrap | `aes-inverse` | None | 1 |
| XTS encrypt | `aes-xts-forward` | None | 1 |
| XTS decrypt | `aes-xts-decrypt` | None | 1 |

Standalone kernels also accept caller-owned instances with
`{ instances: { kernel, kernelSimd } }` instead of module bytes. Include the
scalar `kernel` when supplying `kernelSimd`. CCM uses the listed split module
fields under `instances`.

```js
import { createAESDecipher } from 'cipherlet/aes-wasm-session';
import aesInverse from 'cipherlet/bytes/aes-inverse';
import inverseSimd from 'cipherlet/bytes/inverse-simd';

var decipher = createAESDecipher('cbc', key, {
  modules: { kernel: aesInverse, kernelSimd: inverseSimd }
});
try {
  var length = decipher.decrypt(iv, ciphertext, output);
  if (length === -1) throw new Error('Invalid CBC padding');
} finally {
  decipher.destroy();
}
```

For CBC decryption, keep `aes-inverse` available for short inputs and tails
even when `inverse-simd` handles full batches. CCM requires separate AES and
CTR kernels. Pass `{ aes, ctr: aesCtr }` and optionally `ctrSimd: aesCtrSimd`
from the `aes-ctr` and `aes-ctr-simd` entries. You can also reuse the general
AES set with `{ aes, ctr, ctrSimd }` from `aes`, `ctr` and `ctr-simd`.
AES-CTR processes its counter loop inside Wasm. GCM can use either
the scalar `aes-gcm` module or supply it with the standalone SIMD
`aes-gcm-simd` module. Both use two fixed memory pages for AES state and the
GHASH table. GCM and CCM decryption use forward AES and never require `inverse`.

For raw 12-byte-nonce ChaCha20, `cipherlet/chacha20-wasm-xor` exports
`createChaCha20Xor(key, options)`. Supply the scalar `chacha` kernel and
optionally `chachaSimd`. Setup selects the scalar kernel synchronously when
SIMD is unsupported.
`xor(nonce, input, output, counter?)` provides no authentication. Use the
regular ChaCha20 entry when you need Poly1305, and destroy the session after use.

For raw 24-byte-nonce XChaCha20, `cipherlet/xchacha20-wasm-xor` exports
`createXChaCha20Xor(key, options)`. Supply scalar `chacha` and optionally
`chachaSimd`. The SIMD kernel derives the HChaCha20 subkey and processes the
stream. Unsupported SIMD uses the scalar kernel synchronously.
Its `xor` method provides no authentication; use the regular XChaCha20 entry
when you need Poly1305, and destroy the session after use.

The full ChaCha20 and XChaCha20 factories also require scalar `chacha` and
optionally use `chachaSimd`, including for Poly1305. Salsa20, XSalsa20 and secretbox require `salsa` and
optionally use `salsaSimd` for complete four-block stream batches. The scalar
kernel handles setup, short inputs and tails. Each stream uses one fixed 64 KiB
page and handles its own extended nonce.

### Caller-owned Wasm instances

All Wasm factories and directional sessions accept `instances` in place of
`modules`. Supply the actual `WebAssembly.Instance` objects under the same names
as their binaries. This lets the application choose which slot to use and when
to return it. Opening a key context this way constructs no Wasm module, instance
or memory. JS context setup, key initialization and erasure still run.

```js
import { createChaCha20 } from 'cipherlet/chacha20';
import { chachaWasm } from 'cipherlet/chacha-wasm';
import bytes from 'cipherlet/bytes/chacha';

var code = new WebAssembly.Module(bytes); // share compiled code across slots
var memory = new WebAssembly.Memory({ initial: 1, maximum: 1 });
var instance = new WebAssembly.Instance(code, { e: { m: memory } });
var available = [{ chacha: instance, memory: memory }];

function seal(key, nonce, input, output) {
  var slot = available.pop();
  if (!slot) throw new Error('No free ChaCha20 instance');
  var ctx;
  try {
    ctx = createChaCha20(key, { backend: chachaWasm, instances: slot });
    return ctx.encrypt(nonce, input, output);
  } finally {
    if (ctx) ctx.destroy(); // wipes the entire memory before handing it back
    available.push(slot);
  }
}
```

Use a dedicated unshared memory with equal initial and maximum page counts:
two for AES with GCM, one otherwise. Instantiate every kernel in a slot with
that same `e.m` import. Current kernels re-export the memory, so the factory
can use it directly; for a kernel that only imports memory, include that
memory in the instance set. Supply scalar instances for every context. If you
include a SIMD instance, also include its scalar fallback in the same set.
If an options object contains both `instances` and `modules`, the instance set
is selected and the module set is ignored.

Anyone holding the memory or an instance that exports it can read or modify the
key. Keep both inside trusted code. Supply keys, nonces, messages and outputs in
separate buffers from the workspace. The library does not track ownership,
check that supplied kernels use the same memory, or prevent a second live
context from clearing or overwriting it. Reusing a memory while any context is
live, growing it, or passing buffers backed by it is undefined behavior; the
caller must manage these cases. The workspace is cleared on open and destroyed
with its context. A destroyed context stays unusable. Calling its `destroy()`
again leaves the workspace available to its new owner.

An instance does not expose its original binary. When you instantiate kernels
yourself, use the matching release's audited artifacts. The factory cannot
verify their exports, source bytes, or imported memory identity. Passing bytes
or prepared handles through `modules` performs native WebAssembly validation
where available, but does not enforce the package's 4096-byte build limit.
Caller-supplied oversized, modified, or ABI-incompatible modules are unsupported
and have undefined behavior.

Node can read raw Wasm files through package exports. This uses synchronous
application I/O before synchronous context creation:

```js
var readFileSync = require('node:fs').readFileSync;
var randomFillSync = require('node:crypto').randomFillSync;
var createChaCha20 = require('cipherlet/chacha20').createChaCha20;
var chachaWasm = require('cipherlet/chacha-wasm').chachaWasm;

var bytes = new Uint8Array(readFileSync(require.resolve('cipherlet/wasm/chacha.wasm')));
var key = randomFillSync(new Uint8Array(32));
var cipher = createChaCha20(key, { backend: chachaWasm, modules: { chacha: bytes } });
try {
  var nonce = randomFillSync(new Uint8Array(12));
  var input = new Uint8Array([1, 2, 3]);
  var output = new Uint8Array(input.length + 16);
  cipher.encrypt(nonce, input, output);
} finally {
  cipher.destroy();
}
```

For direct browser ESM loading, serve `dist/esm/` and `wasm/` from the same
release under a versioned directory. Relative imports inside `dist/esm/` must
keep their directory structure. For example, serve the package at
`/vendor/cipherlet/0.2.0/`, and put this code in an external module script:

```js
import { createChaCha20 } from '/vendor/cipherlet/0.2.0/dist/esm/chacha20.mjs';
import { chachaWasm } from '/vendor/cipherlet/0.2.0/dist/esm/chacha-wasm.mjs';

fetch('/vendor/cipherlet/0.2.0/wasm/chacha.wasm').then(function (response) {
  if (!response.ok) throw new Error('Wasm download failed');
  return response.arrayBuffer();
}).then(function (buffer) {
  var key = crypto.getRandomValues(new Uint8Array(32));
  var nonce = crypto.getRandomValues(new Uint8Array(12));
  var input = new Uint8Array([1, 2, 3]);
  var output = new Uint8Array(input.length + 16);
  var cipher = createChaCha20(key, {
    backend: chachaWasm,
    modules: { chacha: new Uint8Array(buffer) }
  });
  try {
    cipher.encrypt(nonce, input, output);
  } finally {
    cipher.destroy();
  }
}).catch(function (error) {
  console.error(error);
});
```

The fetch and promises belong to the application's loader. Library setup and
cipher operations remain synchronous. A matching CSP for same-origin external
scripts and raw Wasm downloads is:

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'
```

Raw Wasm and embedded bytes both require permission to compile Wasm. If policy
prohibits compilation, select the JavaScript backend. Embedded-byte entries
self-decode to `Uint8Array`; they require neither `eval` nor `Buffer`, and
provide an ES5 decoder when `atob` is absent.

All operations are one-shot even when they reuse internal windows for large
messages. GCM and Poly1305 decryption return `-1` without changing output on
authentication failure. CCM decryption instead throws and may have written
unauthenticated plaintext; discard output on failure, including any aliased
input. Follow the output sizes and error contracts in the declarations for
the selected algorithm.

Use backend code and scalar/SIMD kernels from the same exact release. Their
private ABI can change in any release. Upgrade cached assets and application
code together; validation cannot detect a kernel's package version. See the
[README](../README.md) for the algorithm matrix, compatibility floor and
security limitations.
