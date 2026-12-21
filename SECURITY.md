# Security policy

## Reporting a vulnerability

Contact the [maintainer](https://github.com/davlgd) privately. Keep sensitive details out of public issues, pull requests and CI logs. Include the affected revision, platform and observed behaviour. Omit real tokens and private keys.

## Supported use

This project is experimental. The 0.6.0 application API baseline has no external audit. No version has been qualified for production use. Evaluate the [memory contract](./docs/SAFETY.md) and [conformance coverage](./tests/conformance/README.md) before integrating it.

The application owns the trust policy. Select the root key from trusted configuration. A token's root key identifier is a lookup hint. Enforce revocation, time and request-specific restrictions in the application. Treat tokens as bearer credentials.

The library does not fetch keys, consult a clock or maintain a revocation database. Register only the external functions your policy requires. Their behaviour and resource use belong to the host.

## Cryptography

The bundled implementation verifies Ed25519 signatures. The [Biscuit specification](https://doc.biscuitsec.org/reference/specifications) also defines ECDSA with P-256 and P-384. The default build rejects ECDSA samples. The [optional provider](./providers/README.md) supports P-384 with SHA-384 and opt-in P-256 with SHA-256. Never substitute another algorithm when verification is unavailable.

P-256 interoperability requires both the provider build flag and the application policy bit. The one-call API defaults to `BS_ALLOW_ED25519`. To prohibit every algorithm, set `request.algorithms` to zero. A third-party signature also requires its bit in `request.external_algorithms`. The latter permits all known algorithms by default, subject to the global mask. A forbidden algorithm returns `BS_ERR_DISABLED`. Allowing `BS_ALLOW_P256` or `BS_ALLOW_P384` cannot supply a missing implementation and returns `BS_ERR_UNSUPPORTED` when needed. These request settings do not affect the low-level API.

If your deployment excludes Ed25519, omit its bit from the global mask and use the one-call API with a permitted provider. None of these three signature schemes offers post-quantum protection. See the [Biscuit FAQ](https://www.biscuitsec.org/docs/help/faq/) and the [December 2026 NSA advisory for national security systems](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

### Source and changes

[TweetNaCl arithmetic](./src/45_ed25519.inc) derives from the public domain [TweetNaCl source](https://tweetnacl.cr.yp.to/20140427/tweetnacl.c). Its recorded upstream SHA-256 is `02e65bc3013ff2168983365e55906bc783c4c7e0a60d8100f17bb303a17175c4`.

The extraction prefixes symbols, adjusts macros and scales signed carries by multiplication. The [verification code](./src/46_verify.inc) streams SHA-512 input and assembles the verification equation. The [chain verifier](./src/47_chain.inc) also checks the final proof.

The default [ref10 fragment](./src/45_ref10.inc) comes from the [libsodium 1.0.22 release](https://download.libsodium.org/libsodium/releases/libsodium-1.0.22.tar.gz) under its [ISC license](https://github.com/jedisct1/libsodium/blob/1.0.22-RELEASE/LICENSE). Its notice ships in the header. The [importer](./tools/import_ref10.py) verifies the archive SHA-256 before reading named members. It selects functions reachable from verification and proof derivation in `crypto_core/ed25519/ref10`, field types and helpers from `include/sodium/private`, and the zero test from `sodium/utils.c`.

The importer selects the upstream C and bytewise little-endian paths, embeds tables, gives functions internal linkage, prefixes identifiers, renames two shadowing locals, replaces the compile-time array check and drops an alignment hint on a byte table. It preserves the portable implementation's signed shift assumption. Two local cppcheck comments cover the upstream variable scope and arithmetic right shift. The bundled adapter uses the existing streaming SHA-512 and TweetNaCl byte comparison. See [encoding differences](./docs/MIGRATION.md#upgrade-from-070-to-080). This integration does not inherit assurances about an upstream binary.

The variable-time double scalar operation handles public verification inputs. Open proofs use a separate fixed-base operation. The adapter clears its local hash context, digest and point after derivation and clears the SHA-512 padding buffer via volatile writes. This does not assure erasure of compiler-generated copies, registers, nested arithmetic frames or caller storage. The host retains responsibility for input and arena contents.

`BISCUIT_NO_BUNDLED_CRYPTO` lets the host provide the two [Ed25519 primitives](./src/10_config.inc). The external build test checks compilation and linkage. The [optional libsodium adapter](./providers/README.md#ed25519-with-libsodium) checks one bounded signed message at a time. Qualify the exact version, build options and resource limits of any external provider you deploy.

## Evidence and limits

The [checks](./CONTRIBUTING.md#check-your-change) include RFC 8032 cases, runtime diagnostics and short [fuzzing runs](./fuzz/README.md). Sample agreement does not certify the full protocol. The repository makes no claim of independent certification, continuous fuzzing, formal verification or constant-time execution.

The [single-header ECDSA provider](./providers/README.md#single-header-ecdsa) imports pinned micro-ecc and BearSSL code. Review upstream changes and regenerate the import before upgrading. Keep open proofs confidential and account for stack use on the target.
