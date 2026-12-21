# Release notes

## 0.2.0-rc.0 - 2026-12-21

All Wasm cipher factories accept caller-owned kernel instances. An application
can select a set for each context and reuse it after destruction. The library
does not track instance or memory ownership; reusing memory while a context is
live is undefined behavior.

Directional Wasm AES sessions load only the kernels for the selected mode
and direction. Raw ChaCha20 XOR and the full ChaCha/Salsa stream APIs require
a scalar kernel and can accept a matching SIMD instance. Both API families
reuse existing Wasm binaries and accept caller-owned memory. AES
CTR, GCM and CBC decryption sessions, CCM's CTR kernel, and the ChaCha and
Salsa stream families accept an optional SIMD accelerator beside the required
scalar fallback. Setup selects scalar Wasm when SIMD is unavailable. Salsa's
SIMD module processes four-block batches and leaves short inputs and tails to
the scalar kernel.

The 4096-byte Wasm limit is checked during release builds and packaging. Runtime
setup accepts caller-provided modules without enforcing that limit. Oversized,
modified or ABI-incompatible caller modules are unsupported and have undefined
behavior. Cross-realm Uint8Array keys are accepted.

The single-kernel AES-GCM binary fuses payload counter and GHASH work. Its
private kernel ABI changed; replace adapters and Wasm assets together.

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
