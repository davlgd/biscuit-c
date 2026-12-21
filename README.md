# biscuit-c

biscuit-c verifies [Biscuit](https://www.biscuitsec.org/) tokens and evaluates authorization policies in C. It targets gateways and embedded applications that need offline decisions with a fixed memory budget.

The default Ed25519 build ships as one header and uses the buffer you provide for working storage. Define `BISCUIT_BUNDLED_ECDSA` for single-header P-384 and add `BISCUIT_WITH_P256` for P-256. Enable the algorithms in the request policy as well. The [optional providers](./providers/README.md) support Ed25519 through libsodium and ECDSA P-384 or P-256 through OpenSSL.

**0.11.0 renames the header and build options. Follow the [migration guide](./docs/MIGRATION.md) and rebuild all translation units.** The project remains experimental. It verifies Ed25519 signatures and loads Datalog block versions 3.0 through 3.3. Version 0.12 adds optional sealed delegation. Issuance and post-quantum protection are outside the library. Read the [security policy](./SECURITY.md) before choosing a signing algorithm.

The [regular expression engine](./src/125_regex.inc) matches bytes. It omits counted repetitions and named character classes. Check [sample coverage](./tests/conformance/README.md) for the limits of compatibility.

## Requirements

Use a C99 compiler with fixed-width integers and the standard memory functions. The example uses Git and a POSIX shell. Building from the header alone requires neither Python nor a Protobuf compiler.

## Quick start

Run the [authorization example](./examples/authorize.c) with a sealed token from the official sample suite.

```bash
git clone --recurse-submodules https://github.com/davlgd/biscuit-c.git
cd biscuit-c
cc -std=c99 -O2 -I. examples/authorize.c -o authorize
./authorize
```

```text
read file1: allow
write file1: deny
```

The issuer granted both operations. A later block restricts the token to reads. The example checks the same token twice, changing only the requested operation.

If the sample is missing, initialize the [specification submodule](./CONTRIBUTING.md#set-up-the-project).

## Installation

Download [biscuit.h](https://github.com/davlgd/biscuit-c/releases/latest/download/biscuit.h) and [biscuit.h.sha256](https://github.com/davlgd/biscuit-c/releases/latest/download/biscuit.h.sha256) from the [latest release](https://github.com/davlgd/biscuit-c/releases/latest). For reproducible builds, replace `latest/download` with `download/v0.13.0` or the tag you need. Run `sha256sum -c biscuit.h.sha256` on Linux or `shasum -a 256 -c biscuit.h.sha256` on macOS in the download directory.

Copy the verified header into your project. Define `BISCUIT_IMPLEMENTATION` in exactly one C source file.

```c
#define BISCUIT_IMPLEMENTATION
#include "biscuit.h"
```

Include the header normally in other files. Keep the same configuration macros across translation units.

The standard build uses full ref10. Choose `BISCUIT_REF10_COMPACT` for smaller tables or `BISCUIT_TWEETNACL` for the legacy verifier. Review the [migration notes](./docs/MIGRATION.md#upgrade-from-090-to-0100) and [ESP32-C5 measurements](./docs/ESP32-C5.md) before upgrading.

## Using the library

Start with `bs_request_default()`. Supply the binary token, a trusted root key and your own Datalog facts and policies. Set the byte and block limits for your application. Pass a list of revoked identifiers when required. An empty list skips this check.

Call `bs_verify_and_authorize` with a separate writable buffer for each concurrent request. It verifies the chain, checks revocation and evaluates the policy. You can reuse the buffer after the call returns.

Call `bs_decision_allows(decision)` to check the complete result. **Grant access only when `decision.status == BS_OK` and `decision.kind == BS_DECISION_ALLOW`.** A denial, a missing policy and a revoked token have distinct results. The [example](./examples/authorize.c) shows how to handle errors.

Use `bs_verify_and_authorize_ex` for the stage and resource names via `bs_strstage` and `bs_strresource`. A nonzero `bs_pressure_shortfall(info.pressure)` is a lower bound for the first failed reservation, in arena bytes or pool slots. It does not predict total storage.

The lower-level `bs_authorize` evaluates an already prepared world. Its separate verdict type uses `BS_VERDICT_ALLOW`. Applications using that route must verify the token and enforce revocation themselves.

- [Public API and lifetime contracts](./src/20_api.inc)
- [Memory sizing, error handling and portability](./docs/SAFETY.md)
- [Issue and delegate live Biscuits with an ESP32-C5 and a phone](./examples/atelier/README.md)
- [Try offline delegation and revocation on an ESP32-C5](./examples/station/README.md)
- [ESP32-C5 latency and memory results](./docs/ESP32-C5.md) and [test harness](./examples/esp32c5/README.md)
- [Builds, test coverage and remaining limits](./docs/QUALIFICATION.md)
- [Test results and compatibility with biscuit-auth 7.0.0](./tests/conformance/README.md)

## Optional delegation

Enable `BISCUIT_ATTENUATION` to append the single restriction `check if operation("read");` and seal a child using `bs_seal_for_read`. This feature requires a trusted Ed25519 signing callback, a fresh independent 32-byte cryptographically random seed per seal and a flat address space with uintptr_t. The default verifier has no signing dependency. With libsodium development headers and pkg-config, run `make delegation` to exercise the [Unix test adapter](tests/build/delegate.c) on disposable test material.

**Reserve operation facts for the application.** Supply exactly one per decision. Trusted issuers and trusted rules must never add operation facts. The check tests existence, so an extra read fact could satisfy it during a write. Reverify and authorize each use of the child, including current revocations. The original open token keeps its rights.

Read the [delegation contract](docs/SAFETY.md#sealed-delegation) before enabling the option.

## Size

See the [28 KiB micro profile](./docs/SAFETY.md#micro-profile) for tightly constrained workloads. For larger working buffers, try `bs_limits_small()` or the [32 KiB configuration](./docs/SAFETY.md#tiny-profile). See the [measured profiles](./docs/SAFETY.md#measured-profiles) for pool sizes, peak usage and portability checks.

These figures describe the generated source. Measure the [compiled object and stack](./CONTRIBUTING.md#check-your-change) on your target.

<!-- metrics:begin -->
```text
header        20824 lines
header       750263 bytes
```
<!-- metrics:end -->

## Support

Ask a question or report a bug in [GitHub Issues](https://github.com/davlgd/biscuit-c/issues). For sensitive reports, follow the [private reporting instructions](./SECURITY.md#reporting-a-vulnerability).

## Contributing

Read the [contribution guide](./CONTRIBUTING.md) for setup, checks and review. Coding agents should also read [AGENTS.md](./AGENTS.md).

## License

biscuit.h uses the [Apache License 2.0](./LICENSE). The [cryptography notes](./SECURITY.md#cryptography) cover public domain code from TweetNaCl and the ISC-licensed ref10 subset of libsodium. Keep the notice in the header.
