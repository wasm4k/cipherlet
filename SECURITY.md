# Security

This project is in its initial 0.x series. It has automated correctness checks against
independent implementations and browser crypto, but has not had an independent
cryptographic review. Fixes target the current release; older 0.x versions have
no separate maintenance commitment.

For a potential vulnerability, use **Report a vulnerability** in the
[repository's Security tab](https://github.com/wasm4k/cipherlet/security) when
private reporting is available. If that option is unavailable, open an
[issue](https://github.com/wasm4k/cipherlet/issues) requesting a private contact
channel, without vulnerability details. Ordinary bugs and documentation issues
can be reported directly in the issue tracker.

In a private report, include the package version, algorithm and backend,
reproduction steps, expected and observed behavior, and the impact you found.
Use synthetic keys and messages. Never include application secrets or private
user data. Include relevant runtime details to help reproduce the issue.

Callers manage keys and nonces. Nonces and counter ranges must not repeat under
the same key, CBC IVs must be unpredictable, and raw CTR, CBC, XTS and stream
XOR operations do not authenticate messages. AES uses secret-dependent lookup
tables and makes no constant-time guarantee.

Use decrypted bytes only after successful authentication. GCM and Poly1305
decryption return `-1` with output untouched on authentication failure. CCM
throws and may leave unauthenticated plaintext in output, including aliased
input; discard that output. `destroy()` disables further calls and erases the
context's key material and workspace. It does not erase separate caller
input/output arrays. Caller-owned Wasm instances have no ownership tracking:
passing instances with mismatched memories, reusing memory while a context is
live, or passing buffers backed by that memory is undefined behavior. The
caller must keep each memory exclusive for the lifetime of its context. Only
trusted code should hold caller-owned instances or their memory; they can expose key
material throughout the life of the context.

Use JavaScript adapters and all scalar/SIMD Wasm binaries from the same exact
release. Their private ABI can change in any release. See the [README](README.md)
and the declarations for the full API contracts and compatibility requirements.
