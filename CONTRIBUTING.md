# Contributing to biscuit.h

Start with the [library overview](./README.md). These guidelines apply to contributors and coding agents. Agents also follow [AGENTS.md](./AGENTS.md).

## Propose a change

Use [GitHub Issues](https://github.com/davlgd/biscuit-c/issues) for design questions and reproducible bugs. Discuss changes to the public API, cryptographic profile or memory model before implementation. Follow the [security policy](./SECURITY.md) for sensitive reports.

## Set up the project

Follow the [quick start](./README.md#quick-start) to clone the repository. Development also needs GNU Make, Python 3 and Clang. Use GCC as a second compiler on Linux.

For an existing checkout, run this from the repository root.

```bash
git submodule update --init --recursive
make
```

The default target builds the header and runs the unit, conformance, portable arithmetic, external crypto and invariant checks.

Run `make tiny` to check the reduced profile. See the [provider tests](./providers/README.md) for optional libsodium and OpenSSL builds.

See [memory measurements](./docs/SAFETY.md#measured-profiles) for the profile comparison and the Linux 32-bit and Wasmtime execution checks.

For embedded changes, follow the [ESP32-C5 qualification guide](./examples/esp32c5/README.md). Run `make esp32c5-report-test` on a host and `make esp32c5` with ESP-IDF 6.1.1. Keep device logs and build artifacts in the ignored build directory. Hardware measurements require a dedicated board.

## Edit the library

Change the fragments in [src](./src/). The [generator](./tools/amalgamate.py) defines their order. A new fragment needs an entry there.

Regenerate the header and the README measurements after changing a fragment.

```bash
make amalgamate
make metrics
```

Commit the generated header with its sources. Keep build products in the root build directory. The [external crypto test](./tests/build/no_bundled_crypto.c) belongs in source control.

## Reproduce the ref10 import

The committed [fragment](./src/45_ref10.inc) is sufficient for ordinary builds. Run `make check-ref10` to download the pinned release archive into the build directory and verify the import byte for byte. To regenerate after reviewing a change to the [importer](./tools/import_ref10.py), run `python3 tools/import_ref10.py build/libsodium-1.0.22.tar.gz --write`, then `make amalgamate metrics check-ref10`. Keep the upstream license intact. Review source selection, portable fallbacks and acceptance rules on every update.

On a 64-bit development host with 128-bit integer support, run the following checks on the generated header.

```sh
make ref10 ref10-modes ref10-memory CC=clang
make ref10 CC=clang REF10_CFLAGS='$(CFLAGS_ASAN) -O1'
```

The mode checks exercise explicit widths, automatic selection and incompatible options. The memory checks apply the symbol and stack gates to every ref10 build.

## Check your change

Run the common checks from the root. The [CI workflow](./.github/workflows/ci.yml) tests Linux and macOS.

```bash
make check-amalgamation
make test conformance-v7
make example
make invariants stack check-metrics size
make asan conformance-asan
```

The [conformance guide](./tests/conformance/README.md) explains the two suites. The first 7.0 run needs network access, curl, shasum and tar. The size report depends on the target and compiler.

The remaining jobs need LLVM with clang-tidy, scan-build and libFuzzer, plus cppcheck. Use the clang-format version pinned in the [Makefile](./Makefile). With uvx installed, Make selects that version.

```bash
make format-check tidy cppcheck
make analyze
make fuzz-smoke FUZZ_SECONDS=45
```

Linux also runs `make msan`. A separate [CodeQL workflow](./.github/workflows/codeql.yml) is configured for public repositories. Check its status independently. See the [fuzz targets](./fuzz/README.md) and [memory review checklist](./docs/SAFETY.md#review-checklist) for their limits.

The [qualification report](./docs/QUALIFICATION.md) lists the optional provider, constrained memory and execution checks. Run `make differential` with the [provider prerequisites](./providers/README.md) on the same 64-bit development host to compare nine C profiles against the locked Rust reference.

## Commit messages

Use an English imperative subject that describes one change. Examples from the history follow.

```text
Add token-wide symbol and public key tables, predicate, fact and scope printers
Parse Datalog source: an iterative lexer and parser, with tests
```

## Open a pull request

Target `main` and link the issue. Describe the observable change, the checks you ran, and any changes to memory use or compatibility. List skipped checks and their reasons. A draft pull request can run CI while review continues.

Before merging, resolve review findings and repeat affected checks. For milestone work, record agreement from the adversarial reviewer on the final revision. Publish a version tag only after the milestone criteria and CI pass on the integrated revision.

## Publish a version

1. Include English notes in `docs/releases/X.Y.Z.md` in the release PR. Describe the changes, upgrade steps, validation and known limits. Align all four `BS_VERSION_*` macros with the version. Run `python3 tools/test_release.py` from the repository root.
2. Record explicit independent agreement on the final revision, including the notes. Check that the integrated tree matches the reviewed tree. Confirm the milestone named `X.Y.Z` has no open issues and both CI and CodeQL succeeded on that commit on `main`.
3. Create and push a new annotated `vX.Y.Z` tag on that commit. This is the maintainer's approval to publish. The [release workflow](./.github/workflows/release.yml) checks the tag and automated evidence. The review decision remains the maintainer's responsibility. Close the milestone after tagging.

The workflow accepts only the newest stable version. It reads `biscuit.h` from the Git object for the tagged commit, creates a draft and checks the names, sizes and SHA-256 digests of both uploaded assets before publication. Download both files from the published release and verify the checksum. Never replace an existing release or move a tag.

To check eligibility without writing to GitHub, fetch tags and `origin/main` in a full clone, sign in with GitHub CLI and run `python3 -I tools/release.py vX.Y.Z` before publication. For a missed trigger or a failed check, resolve the reason first. Run **Publish biscuit.h** from **main** with the existing tag. Any existing release or draft blocks another attempt. Inspect partial drafts and resolve them explicitly before retrying. The first release, `v0.13.0`, uses notes from main because the pinned tag predates this workflow.

## Contributions made with AI tools

AI-assisted contributions are welcome. Disclosure and AI-specific commit trailers are optional. The author remains responsible for the change, its tests and the accuracy of the review. The same reporting rules apply to everyone.
