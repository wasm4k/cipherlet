# Release notes

## Unreleased

All Wasm cipher factories accept caller-owned kernel instances. An application
can select a set for each context and reuse it for another key after destruction.
The kernels re-export the memory they import. With `instances.mode: 'shared'`,
multiple live keys can use the same slot. Switching keys restores prepared
state; consecutive operations on the same key keep it in Wasm.

Directional Wasm AES sessions load only the kernels for the selected mode
and direction. Raw ChaCha20 XOR can use a single scalar or SIMD instance.
Both APIs reuse existing Wasm binaries and accept caller-owned memory.

## 0.1.0

`cipherlet@0.1.0` is prepared for the first public release on the `latest` npm tag.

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
