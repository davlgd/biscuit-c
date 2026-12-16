# Experimental qualification report

## 0.10.0 profile and request changes

Full ref10 is the standard build. See [migration](./MIGRATION.md#upgrade-from-090-to-0100) and [micro limits](./SAFETY.md#micro-profile). The 0.9.0 hardware comparison below uses the older defaults. Its full and legacy arithmetic are still available.

On macOS arm64, a local instrumented Clang build at -O2 timed `bs_world_parse` inside the one-call path on the sealed example with tiny pools, 32 parser scratch entries and 64 regex instructions. Three series each alternated 10,000 read and write decisions. The policy parser used 3.50 to 3.83 ms out of 936 to 962 ms per series, about 0.4% including clock overhead. This single short policy cannot predict costs for longer policies. A prepared world would retain token-specific symbol indices, scopes and borrowed storage. The library keeps per-request parsing and supports typed facts separately.

## 0.9.0 ESP32-C5 qualification

The [0.9.0 milestone](https://github.com/davlgd/biscuits.h/milestone/9) compares three standalone builds on one ESP32-C5HR8. The generated header has SHA-256 `f550a0a5444f7c35aa482bebad9130856b8031a96aebb77a6e1d275d5df35abc`. All three images use the tiny profile. They link the same Wi-Fi and UDP workload, even during the offline phase.

| ESP-IDF 6.1.1, ESP32-C5 | Application binary, bytes |
| --- | ---: |
| Default | 864,816 |
| ref10 full | 909,904 |
| ref10 compact | 880,320 |

The sizes are local application binary file lengths. They exclude the bootloader and partition table. The previous minimal application used a different workload and configuration. See the [on-board results](./ESP32-C5.md) for latency, internal heap and stack headroom and the [protocol](../examples/esp32c5/README.md) to repeat the measurements.

## 0.8.0 standalone ref10

The [0.8.0 milestone](https://github.com/davlgd/biscuits.h/milestone/8) adds four opt-in [build configurations](./MIGRATION.md#upgrade-from-070-to-080). The generated header has SHA-256 `e142e9fa8cec974ee46d7df0dd1edc2dbd2e5016dbad43c3a7a2b58499d1cef2`. It grew from 370,874 to 619,851 bytes because it contains both representations and their tables. Only the selected implementation is compiled. TweetNaCl remains the default. Changing the default requires a separate decision about acceptance rules.

Each ref10 configuration passed the [crypto tests](../tests/unit/test_crypto.c), including public key derivation from RFC 8032 examples, multipart verification and rejection cases. Optimized and ASan/UBSan builds matched both Ed25519 suites with default and tiny settings on macOS arm64. The largest tiny arena reservation was 31,536 bytes. Each configuration passed the symbol and direct-call checks. The deepest estimated public path on this host was 6,144 bytes, in policy evaluation.

### Decision latency on macOS arm64

The same C17 driver used Apple Clang 21 with `-O2 -fno-strict-aliasing`, a 64 KiB reusable arena and small pools. All six binaries had distinct SHA-256 values. Each ran three series in changing order on the [two sample inputs](./ED25519.md#decision-latency). Each series alternated 500 read and write decisions after 20 warm-ups, checking the result, policy and failed check count every time. Values are medians of run medians in microseconds. The peak arena reservation was 42,256 bytes across these examples.

| Configuration | Sealed | Open |
| --- | ---: | ---: |
| 0.7.0 default | 3,665 | 2,997 |
| 0.8.0 default | 3,656 | 3,011 |
| ref10 51, full | 93 | 73 |
| ref10 51, compact | 93 | 631 |
| ref10 25/26, full | 211 | 162 |
| ref10 25/26, compact | 212 | 713 |

Open proofs require key derivation. Compact builds keep that step on TweetNaCl. The host was shared and the workload covers two inputs. The [release review](https://github.com/davlgd/biscuits.h/pull/26) records the separate endurance checks on the sealed sample. One run per ref10 configuration uses one million alternating decisions, with 8 MB of timing samples in the driver outside the arena. These tests do not establish worst-case latency or total memory use.

### ESP32-C5 build comparison

The [same minimal application](./ED25519.md#esp32-c5-build-comparison) was linked with the 0.8.0 header, ESP-IDF 6.1.1 and RISC-V GCC 15.2 at size optimization. The target automatically selected 25/26-bit limbs. The heap request was 64 KiB and the task stack was configured for 16 KiB. All table entries are bytes.

| Configuration | Application image | Static HP SRAM | Estimated direct library path |
| --- | ---: | ---: | ---: |
| Default | 164,450 | 45,452 | 5,408 |
| ref10 full | 209,536 | 45,452 | 5,152 |
| ref10 compact | 179,956 | 45,452 | 5,872 |

The path estimate sums compiler frames along direct calls. It may count tail calls conservatively and omits other components, indirect calls, runtime helpers and interrupts. Account for the task stack once. No firmware was flashed. These figures do not establish execution time, actual heap use or stack headroom on hardware.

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
| Ed25519, explicit TweetNaCl | 48 of 50 | 50 of 54 |
| Ed25519, small pools | 48 of 50 | 50 of 54 |
| Ed25519, each of four ref10 builds | 48 of 50 | 50 of 54 |
| Ed25519 and P-384 | 48 of 50 | 52 of 54 |
| All three schemes | 50 of 50 | 54 of 54 |

Every remaining case returned the expected unsupported result. The full profile reproduces five rejections before evaluation and 45 evaluations in the first suite, then six rejections and 48 evaluations in the second. These counts include denials. Tests compare policy choices, failed checks and error categories. They also check proof type, primary revocation identifiers and denial on the alternate ECDSA identifiers returned by Rust.

The [provider checks](../providers/README.md) add eight ephemeral cases with P-384 and P-256 roots. The reference time limit is five seconds. Timing, error messages and instruction counts are outside the comparison.

## Builds and resources

- Local tests used macOS arm64, Apple Clang 21, Rust 1.100.1 and OpenSSL 4.1.1. C99, C17 and C23 consumers ran at two optimization levels. The Linux jobs add GCC and MemorySanitizer for the core.
- The [portability run](https://github.com/davlgd/biscuits.h/actions/runs/49615922201/job/152797696433) executed the same sealed example on Linux i386 with GCC 15.2 and wasm32-wasi with Zig 0.14.1 and Wasmtime 51.0.0. Both used 4-byte pointers and 8-byte arena alignment. Read was allowed and write denied.
- The i386 example peaked at 262,252 and 29,644 bytes with default and small pools. The wasm32 example peaked at 281,836 and 32,588 bytes. See [measurements](./SAFETY.md#measured-profiles) for macOS, stack estimates and storage outside the arena.
- The [workflow](../.github/workflows/ci.yml) runs AddressSanitizer and UndefinedBehaviorSanitizer on the core and nine C profiles. The system libcrypto binary has its own allocator and build flags. Check each run for actual outcomes.

## Limits before a stable release

Use the [one-call API](../src/20_api.inc) with an explicit root, algorithms and limits. Keep the token, request, execution buffer and callback data separate. Grant access only for `BS_OK` with `BS_DECISION_ALLOW`. A caller using the low-level API must implement its own policy and revocation path.

The tests cover sample semantics. Differences remain in [deserialization limits](./SAFETY.md#decode-limits), byte-oriented regular expressions, diagnostics and resource accounting. Physical testing covers two inputs on one ESP32-C5. There is no general proof of memory safety or post-quantum profile. The [0.6.0 milestone](https://github.com/davlgd/biscuits.h/milestone/6) adds a separate consumer build and configuration checks. See the [migration guide](./MIGRATION.md) for the application API baseline and remaining decisions before 1.0.
