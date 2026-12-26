# Release notes

## 0.2.0 - 2026-12-26

Upgrade the JavaScript adapters and cached Wasm assets together. The private
kernel ABI changed, including the single-kernel AES-GCM path that combines
payload counter and GHASH work.

All Wasm cipher factories accept caller-owned kernel instances. An application
can select a set for each context and reuse it after destruction. Repeating
`destroy()` on an old context leaves its former workspace untouched. The
caller must keep the workspace exclusive while a context is live.

Use `createAESCipher` or `createAESDecipher` to load only the kernels for one
mode and direction. CTR, GCM and CBC decryption accept an optional SIMD
accelerator alongside the required scalar kernel. CBC decryption uses
`inverse-simd` for bulk work and `aes-inverse` for short inputs and tails.
CCM accepts both the general and standalone CTR pairs.

New raw ChaCha20 and XChaCha20 XOR sessions accept caller-owned memory.
The ChaCha and Salsa families select optional SIMD during synchronous setup
and fall back to scalar Wasm. The JavaScript Poly1305 implementation now
processes pairs of blocks on long inputs.

The 4096-byte Wasm limit is checked during release builds and packaging. Runtime
setup accepts caller-provided modules without enforcing that limit. Oversized,
modified or ABI-incompatible caller modules are unsupported and have undefined
behavior. Cross-realm Uint8Array keys are accepted.

## 0.1.0

`cipherlet@0.1.0` was the first public release on the `latest` npm tag.

The release provides AES-CTR, CBC, GCM, CCM, KW, KWP and XTS;
ChaCha20/XChaCha20 with Poly1305; and Salsa20/XSalsa20 with XSalsa20 secretbox.
Each algorithm has separate native ESM and CommonJS entries with TypeScript
declarations. Callers select the Wasm adapter or handwritten ES5 JavaScript
backend explicitly. Unused ESM algorithms and payloads can be removed by bundlers.

Wasm entries export decoded bytes; raw `.wasm` files are also included. Every
kernel is at most 4096 bytes. Scalar kernels require Wasm MVP; optional SIMD128
kernels fall back to scalar during synchronous setup. Contexts use fixed
64 KiB memory, except GCM-enabled AES, which uses 128 KiB. Larger messages reuse
bounded windows. Calls are synchronous, take byte arrays and write to caller
outputs. Compiled modules can be shared across independent key contexts.

This package has no runtime dependencies, installation hooks, aggregate root
entry, or implicit backend selection. The kernel ABI and backend interface
are private: all code and binaries must come from the same exact release.
Public JavaScript APIs may change during the 0.x series.

Authentication failure leaves GCM and Poly1305 outputs unchanged and returns
`-1`. CCM throws and may leave unauthenticated plaintext in caller output;
discard that output. AES uses secret-dependent tables and makes no constant-time
guarantee. The release has automated cross-checks against independent
implementations and browser crypto, but no independent cryptographic review.

See the [README](README.md) and [usage examples](docs/usage.md) for installation
and API details.
