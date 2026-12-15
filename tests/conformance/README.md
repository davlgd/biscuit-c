# Biscuit conformance

The default build verifies Ed25519. The [runner](./run.py) feeds binary tokens and authorizer programs to the [C adapter](./shim.c). One token may have several validations. A correct rejection counts as a matching outcome.

| Corpus | Tokens in scope | Expected outcomes in scope | Explicit ECDSA rejections |
| --- | --- | --- | --- |
| [Pinned specification](../../vendor/biscuit-spec) | 36 of 38 | 48 of 50 | 2 P-256 |
| [biscuit-auth 7.0.0](https://crates.io/crates/biscuit-auth/7.0.0) | 37 of 41 | 50 of 54 | 2 P-256 and 2 P-384 |

These are expected counts. Run the [checks](../../CONTRIBUTING.md#check-your-change) for the actual score. The two suites overlap. Version 7.0.0 identifies the Rust package. Its Datalog block versions still range from 3 to 6.

The P-384 build matches 52 of 54 validations in the Rust suite. The full provider matches 50 of 50 in the specification suite and 54 of 54 in the Rust suite. These samples cover a subset of the protocol. See the [provider checks](../../providers/README.md) for the independent test of open, sealed and mixed chains.

## Inputs and comparison

The Makefile checks the published crate's SHA-256 before extracting its samples. The runner accepts the original JSON and the tagged `type` and `value` format. Supply `--samples` with a directory containing the manifest and token files to select another corpus.

The Ed25519 profile requires all five tiers. It requires an explicit unsupported result for the ECDSA samples. The [optional provider](../../providers/README.md) uses `--p384` to require P-384 and reject P-256. With neither flag, the runner compares every algorithm.

| Tier | Comparison |
| --- | --- |
| `decode` | Expected parsing outcome, including reference visibility after successful verification |
| `revocation_ids` | Primary identifiers in block order and denial for each recorded ECDSA alias |
| `signatures` | Chain and proof verification |
| `blocks` | Rendered Datalog with surrounding whitespace stripped |
| `authorize` | Policy index on success, normalized error and applicable failed checks otherwise |

A missing expected value skips the corresponding comparison. Errors in the adapter itself fail the run. The adapter registers the sample-specific function `extern::test`. The library supplies no such function.

## Adapter protocol

The adapter prints one JSON object per invocation. A normal rejection exits with status zero. To list the supported tiers after building the tests, run the capability probe.

```bash
./build/conformance_shim --capabilities
```

For evaluation the runner supplies `--token` with a file path, `--root-key` with the hexadecimal public key and `--authorizer-stdin`. The adapter reads the policy from standard input.

On success the result contains `ok` and a policy index. On failure it contains `ok` set to false and an error kind. A decoding failure also reports a decode error. Use `--json` on the runner to save per-case results.

## Cross-checking the public API

For each validation, the shim first calls `bs_verify_and_authorize` with all known algorithm bits enabled. It reuses the same arena storage for the detailed API. The shim fails on a status, decision, policy or failed-check count mismatch. The detailed API supplies the text of failed checks. Set `SHIM_TRACE=1` when invoking the shim directly to print the one-call arena peak on standard error.

## Live comparison

`make differential` compiles the [reference driver](./differential.rs) with the checksum-verified crate, its original lock file and the serialization feature. It reads a public token file and the trusted authorizer from standard input. It uses the suite's test function and a five-second Rust time allowance. The C work budget has different units.

The [comparison](./differential.py) checks the live Rust outcome against the recorded case. It compares eight C profiles (including all four ref10 configurations) with the live outcome, including the verification stage, proof type, policy index and kind, failed check texts, error category and revocation behaviour. An algorithm outside a profile must yield an explicit unsupported result. The driver reports a mismatch as a failed process. See the [qualification report](../../docs/QUALIFICATION.md) for counts and remaining differences.
