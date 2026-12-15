# Experimental qualification report

## 0.7.0 memory and provider profiles

The candidate header has SHA-256 `348d543f48920f0cd5ffbc6f9dd076f5fbf0de2ec5091701e217ee3fac7d4d65`. The [milestone](https://github.com/davlgd/biscuits.h/milestone/7) tracks the experiments, the reduced profile and the external Ed25519 adapter. Run `make tiny` for the standalone case and `make sodium` with libsodium development files installed. Both targets check the generated header against the specification and biscuit-auth 7.0.0 samples.

See the [Ed25519 implementation comparison](./ED25519.md), the [tiny profile](./SAFETY.md#tiny-profile) and the [optional libsodium adapter](../providers/README.md#ed25519-with-libsodium). The default cryptographic implementation remains unchanged.

## 0.6.0 application baseline

The candidate header has SHA-256 `66962ef0558c8c6560f3fdc8d248f35178c51f8cd55e13eb35c2735f8ec0616c`. The [release issue](https://github.com/davlgd/biscuits.h/issues/12) tracks the reviewed revision. The application API retains the 0.5.0 request and decision types. The separate consumer test also checks the configured block and depth bounds. See the [migration guide](./MIGRATION.md).

## 0.5.0 reference

The SHA-256 of the measured source is `43a4b39583065f04707664b33da7d1c2a73446660d3b31c4bb86a5c9acf726dc`. Reproduce the checks using [CONTRIBUTING](../CONTRIBUTING.md) and compare the checksum with the integrated [CI run](https://github.com/davlgd/biscuits.h/actions/workflows/ci.yml). Each workflow summary identifies the checked revision. Pull request runs can use temporary merge commits.

## Live comparison with biscuit-auth 7.0.0

The [reference driver](../tests/conformance/differential.rs) uses the upstream crate and locked dependencies. The [comparison](../tests/conformance/differential.py) passes identical binary inputs, root keys and authorizer text to both implementations. The two suites overlap.

| Cases matching Rust | Specification | Version 7 samples |
| --- | ---: | ---: |
| Ed25519, default pools | 48 of 50 | 50 of 54 |
| Ed25519, small pools | 48 of 50 | 50 of 54 |
| Ed25519 and P-384 | 48 of 50 | 52 of 54 |
| All three schemes | 50 of 50 | 54 of 54 |

Every remaining case returned the expected unsupported result. The full profile reproduces five rejections before evaluation and 45 evaluations in the first suite, then six rejections and 48 evaluations in the second. These counts include denials. Tests compare policy choices, failed checks and error categories. They also check proof type, primary revocation identifiers and denial on the alternate ECDSA identifiers returned by Rust.

The [provider checks](../providers/README.md) add eight ephemeral cases with P-384 and P-256 roots. The reference time limit is five seconds. Timing, error messages and instruction counts are outside the comparison.

## Builds and resources

- Local tests used macOS arm64, Apple Clang 21, Rust 1.100.1 and OpenSSL 3.5.10. C99, C17 and C23 consumers ran at two optimization levels. The Linux jobs add GCC and MemorySanitizer for the core.
- The [portability run](https://github.com/davlgd/biscuits.h/actions/runs/49615922201/job/152797696433) executed the same sealed example on Linux i386 with GCC 15.2 and wasm32-wasi with Zig 0.14.1 and Wasmtime 51.0.0. Both used 4-byte pointers and 8-byte arena alignment. Read was allowed and write denied.
- The i386 example peaked at 262,252 and 29,644 bytes with default and small pools. The wasm32 example peaked at 281,836 and 32,588 bytes. See [measurements](./SAFETY.md#measured-profiles) for macOS, stack estimates and storage outside the arena.
- The [workflow](../.github/workflows/ci.yml) runs AddressSanitizer and UndefinedBehaviorSanitizer on the core and the four C profiles. The system libcrypto binary has its own allocator and build flags. Check each run for actual outcomes.

## Limits before a stable release

Use the [one-call API](../src/20_api.inc) with an explicit root, algorithms and limits. Keep the token, request, execution buffer and callback data separate. Grant access only for `BS_OK` with `BS_DECISION_ALLOW`. A caller using the low-level API must implement its own policy and revocation path.

The tests cover sample semantics. Differences remain in [deserialization limits](./SAFETY.md#decode-limits), byte-oriented regular expressions, diagnostics and resource accounting. There is no physical-device qualification, general proof of memory safety or post-quantum profile. The [0.6.0 milestone](https://github.com/davlgd/biscuits.h/milestone/6) adds a separate consumer build and configuration checks. See the [migration guide](./MIGRATION.md) for the application API baseline and remaining decisions before 1.0.
