# Optional cryptographic providers

The default header is self-contained. Enable a provider explicitly and run its tests on each target.

## Ed25519 with libsodium

Use [sodium.c](./sodium.c) if you already link libsodium. For a faster standalone build, see [bundled ref10](../docs/MIGRATION.md#upgrade-from-070-to-080). Install libsodium development files and pkg-config. Use the same configuration for all translation units. Only the application defines `BISCUIT_IMPLEMENTATION`.

```sh
mkdir -p build
pkg-config --modversion libsodium
cc -std=c99 -O2 -fno-strict-aliasing -I. -DBISCUIT_NO_BUNDLED_CRYPTO \
  $(pkg-config --cflags libsodium) examples/authorize.c providers/sodium.c \
  $(pkg-config --libs libsodium) -o build/authorize-sodium
./build/authorize-sodium
make sodium
```

The example requires the specification submodule. The provider uses [detached Ed25519 verification](https://doc.libsodium.org/public-key_cryptography/public-key_signatures). The multipart API uses Ed25519ph, a different scheme. The adapter copies the signed parts into a fixed stack buffer for each verification. Its default capacity is **2,048 bytes per signed message**, including framing. A token can contain several such messages. The token length limit and arena capacity are independent.

Increasing `BS_SODIUM_MAX_MESSAGE` at build time increases the adapter's stack reservation. Budget for calls into libsodium as well. Its initialization, allocation and stack behavior are outside the header's memory guarantees. The adapter clears the temporary secret key after deriving an open proof's public key.

A message above capacity returns `BS_ERR_LIMIT`. Initialization and proof derivation failures return `BS_ERR_PROVIDER`. A failed signature check returns `BS_ERR_SIGNATURE`. All three stop authorization without retrying another implementation. Run the tests on the exact libsodium build you plan to ship. They cover Ed25519 vectors, revocation, capacity boundaries, an injected initialization failure and both sample suites with three arena profiles. The system library is outside the adapter's sanitizer coverage.

## Single-header ECDSA

Define `BISCUIT_BUNDLED_ECDSA` in every translation unit for P-384/SHA-384. Add `BISCUIT_WITH_P256` to accept P-256/SHA-256 as well. Use the same [request policy](#choose-a-profile) as the OpenSSL provider. Do not link the two providers together. Run `make embedded-ecdsa` for both builds and `make provider-reference` to include freshly generated reference tokens.

The implementation streams signed spans and uses stack buffers, including a 256-byte conversion buffer. DER signatures must round-trip exactly. The request API checks both equivalent revocation identifiers. An open token contains a delegation secret. Protect the original token and task stack. The adapter clears its point buffers and the import clears the local private scalar and regularized copies. This does not guarantee erasure of compiler spills or all internal arithmetic temporaries.

The [import tool](../tools/import_ec.py) selects portable 32-bit C from [micro-ecc](https://github.com/kmackay/micro-ecc/tree/13d27b5c093ff99246b87bad0b4e496afcd5fa41) and SHA-2 and DER routines from [BearSSL 0.6](https://bearssl.org/). Their license notices ship in the header. The tool pins both source archives, prefixes internal declarations and excludes signing and RNG configuration. It enables the upstream constant-time and cache-safe options for key derivation. Timing still depends on target instructions and compiler output. No side-channel certification is implied.

## ECDSA with OpenSSL 3

Use [openssl.c](./openssl.c) for ECDSA P-384 with SHA-384 and optional P-256 with SHA-256. The default [header](../biscuit.h) has no OpenSSL dependency. P-384 is classical cryptography. Choosing this profile does not provide post-quantum protection.

### Build and test

Install OpenSSL 3 development files and pkg-config. Check that pkg-config selects the intended libcrypto. The reference comparison also requires a Rust toolchain and downloads the dependencies locked by biscuit-auth 7.0.0.

```bash
pkg-config --modversion libcrypto
make provider
make provider-full
make provider-reference
```

Compile [the provider](./openssl.c) separately, link libcrypto and define `BISCUIT_WITH_P384` for every translation unit including the provider. See the [Makefile](../Makefile) for compiler flags. Keep `BISCUIT_IMPLEMENTATION` in one application file.

The `provider` target enables P-384. The `provider-full` target adds `BISCUIT_WITH_P256` for interoperability. Apply that flag consistently in addition to `BISCUIT_WITH_P384`. Building the full provider does not change the default request policy.

### Choose a profile

Start with `bs_request_default()`. Set `request.root.alg` to `BS_ALG_SECP384R1` for a 49-byte compressed P-384 root. Use `BS_ALLOW_P384` as the global mask for P-384 alone. For a 33-byte compressed P-256 root set `BS_ALG_SECP256R1` and explicitly include `BS_ALLOW_P256` in the mask. For mixed chains, explicitly include each permitted algorithm. The external mask further restricts third-party signatures. The default request still permits only Ed25519.

Use `bs_verify_and_authorize` for algorithm policy and revocation. The lower-level parser and verifier assume an Ed25519 root. The low-level identifier accessor returns only the transmitted signature. The request API checks both ECDSA revocation identifiers against your list. Supply trusted opaque byte strings for every entry.

OpenSSL initialization and processing errors can produce `BS_ERR_PROVIDER`. Key validation and signature mismatches can produce `BS_ERR_SIGNATURE`. Both require refusal. The status is not a precise OpenSSL diagnostic.

### Qualification limits

The P-384 build matches 52 of 54 upstream 7.0.0 validations and explicitly rejects two P-256 cases. The full build matches all 54 validations. The [Rust comparison](../tests/conformance/provider.rs) also exercises P-384 and P-256 roots, open and sealed proofs, mixed chains, policy rejection and revocation. It creates temporary test keys on each run. The reference executable uses the checked crate and its lock file.

OpenSSL uses its own heap and stack outside the caller's arena. On macOS arm64 with the P-384 build, Clang at `-O2` and OpenSSL 3.5.10, the largest provider adapter frame measured 272 bytes, plus 80 bytes in its key importer. Those figures exclude libcrypto and the calling code. The full provider has no fixed memory bound. The core stack and allocation checks cover the default build. Measure linked code and peak memory on each target.
