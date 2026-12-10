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

To reuse compiled code across keys and enable optional SIMD, include both the
scalar and SIMD bytes in `prepareModules`. It compiles synchronously and retains
code without retaining keys or context memory. Each context still owns its
state. Unsupported SIMD selects the scalar kernel during setup:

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
  // first.simd and second.simd report the selected accelerator.
} finally {
  first.destroy();
  if (second) second.destroy();
}
```

Keep prepared handles with the same package instance and module format as
their backend. Handles prepared by CommonJS cannot be passed to the ESM
runtime, or vice versa. Raw byte arrays work with either format. Importing
optional SIMD is the caller's choice; omit its entry and field for scalar-only
execution. No JavaScript fallback is imported by a Wasm backend.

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
`/vendor/cipherlet/0.1.0/`, and put this code in an external module script:

```js
import { createChaCha20 } from '/vendor/cipherlet/0.1.0/dist/esm/chacha20.mjs';
import { chachaWasm } from '/vendor/cipherlet/0.1.0/dist/esm/chacha-wasm.mjs';

fetch('/vendor/cipherlet/0.1.0/wasm/chacha.wasm').then(function (response) {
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
