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

### One mode and direction

`cipherlet/aes-wasm-session` exposes `createAESCipher(mode, key, options)` and
`createAESDecipher(mode, key, options)`. Each has one message method, `encrypt`
or `decrypt`, with the same arguments, output sizing and error behavior as
the corresponding AES operation. Wrap and unwrap take no IV. Each call processes
a complete message; the session can process another message with the same key.
GCM decryption authenticates before it writes plaintext.

```js
import { createAESCipher } from 'cipherlet/aes-wasm-session';
import aesCtr from 'cipherlet/bytes/aes-ctr';

var cipher = createAESCipher('ctr', key, { modules: { kernel: aesCtr } });
try {
  cipher.encrypt(counter, plaintext, output);
} finally {
  cipher.destroy();
}
```

For an exact single-module choice, pass `{ modules: { kernel } }` instead of
the split module map. The selected scalar binary has no fallback. Invalid or
incompatible modules throw during synchronous setup. The measured
single-module choices are:

| Operation | Exact module | Memory |
| --- | --- | ---: |
| CTR, either direction | `aes-ctr.wasm` | 1 page |
| GCM, either direction | `aes-gcm.wasm` | 2 pages |
| CBC encrypt; KW/KWP wrap | `aes.wasm` | 1 page |
| CBC decrypt; KW/KWP unwrap | `aes-inverse.wasm` | 1 page |

The same exact choice can use caller-owned instances with
`{ instances: { kernel } }` instead of module bytes.

```js
import { createAESDecipher } from 'cipherlet/aes-wasm-session';
import aesInverse from 'cipherlet/bytes/aes-inverse';

var decipher = createAESDecipher('cbc', key, { modules: { kernel: aesInverse } });
```

CCM and XTS decryption retain their existing module sets; XTS encryption
already uses `aes.wasm` alone. Split sessions accept prepared modules or exact
`instances`. GCM uses two pages, and every other operation uses one.

For the split path, use prepared modules or pass exact `instances`, including
`mode: 'shared'`, as described below.

The AES accelerators implement bulk operations. For example, `ctrSimd` runs
eight counters together; the scalar kernels handle key and table setup, short
inputs and counter-field boundaries. Those kernels are used on SIMD-capable
engines too. GCM and CCM decryption use forward AES and never require `inverse`.

For raw 12-byte-nonce ChaCha20, `cipherlet/chacha20-wasm-xor` exports
`createChaCha20Xor(key, options)`. Supply `{ modules: { chachaSimd } }` to
require SIMD, or also supply `chacha` as a fallback. Setup selects one kernel;
a SIMD-only request fails synchronously if the engine cannot use it.
`xor(nonce, input, output, counter?)` provides no authentication. Use the
regular ChaCha20 entry when you need Poly1305, and destroy the session after use.

For raw 24-byte-nonce XChaCha20, `cipherlet/xchacha20-wasm-xor` exports
`createXChaCha20Xor(key, options)`. It can use `{ modules: { chachaSimd } }`
alone; the SIMD kernel derives the HChaCha20 subkey and processes the stream.
Add `chacha` as a scalar fallback when SIMD is unavailable. Its `xor` method
provides no authentication; use the regular XChaCha20 entry when you need
Poly1305, and destroy the session after use.

Both raw stream entries use one fixed 64 KiB workspace page. For
ChaCha20-Poly1305 and XChaCha20-Poly1305, supply `chacha` and add `chachaSimd`
to accelerate the stream. For Salsa20, XSalsa20 and secretbox, the equivalent
pair is `salsa` and `salsaSimd`. The scalar file alone supports every operation
in its family. With SIMD enabled it still handles extended-nonce setup or
Poly1305 as the mode requires.

### Caller-owned Wasm instances

The development version accepts `instances` instead of `modules` on all six
factories. Supply the actual `WebAssembly.Instance` objects under the same names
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
two for AES with GCM, one otherwise. Instantiate all kernels in a slot with that
same `e.m` import. Current kernels re-export it as `memory`, so the factory can
check their identity and you can omit the `memory` field from the slot.
For a compatible kernel that only imports memory, this field is required;
the caller must ensure it is the actual import. Supply the scalar kernels even
when adding SIMD instances; omit any accelerator the host cannot instantiate.

Anyone holding the memory or an instance that exports it can read or modify the
key. Keep both inside trusted code. Supply keys, nonces, messages and outputs in
separate buffers from the workspace. In the default exclusive mode, the entire
workspace is cleared on open and on destruction; a second live context cannot
use it. Do not grow the memory (even by zero pages) or instantiate another
kernel into it while in use. The application owns exclusivity across package
copies, module formats and direct kernel calls. A destroyed context stays unusable.

An instance does not expose its original binary. When you instantiate kernels
yourself, use the matching release's audited artifacts; the factory can check
exports and visible memory identity but cannot verify the original size or code.
Passing bytes or prepared handles through `modules` retains the normal size checks.

#### Several live keys on one slot

Set `mode: 'shared'` on the instance set when several keys should stay live on
the same unshared Wasm memory. Operations remain synchronous:

```js
var slot = { chacha: instance, mode: 'shared' };
var a = createChaCha20(keyA, { backend: chachaWasm, instances: slot });
var b;
try {
  b = createChaCha20(keyB, { backend: chachaWasm, instances: slot });
  a.encrypt(nonceA, messageA, outputA);
  b.encrypt(nonceB, messageB, outputB);
  a.decrypt(nonceA, outputA, plaintextA);
} finally {
  a.destroy();
  if (b) b.destroy();
}
```

Each call processes a complete message. Consecutive calls on the resident key
do not copy its key state. Switching keys restores the incoming key's prepared
state and clears the previous key's scratch. The payload window stays in Wasm.
Calls on the slot cannot overlap or re-enter, and an exclusive context cannot
use it until every shared context is destroyed.

Each ChaCha or Salsa context keeps a 32-byte key snapshot. AES keeps its
expanded keys and, when enabled, a 64 KiB GHASH table per key; the public AES
lookup tables are shared. Destroying a context wipes its snapshot and wipes the
workspace if its key is resident. Destroying a parked context leaves the other
key alone. Separate slots avoid switch costs when keys alternate frequently.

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
