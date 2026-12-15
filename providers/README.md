# Optional OpenSSL 3 provider

Use [openssl.c](./openssl.c) for ECDSA P-384 with SHA-384 and optional P-256 with SHA-256. The default [header](../biscuits.h) has no OpenSSL dependency. P-384 is classical cryptography. Choosing this profile does not provide post-quantum protection.

## Build and test

Install OpenSSL 3 development files and pkg-config. Check that pkg-config selects the intended libcrypto. The reference comparison also requires a Rust toolchain and downloads the dependencies locked by biscuit-auth 7.0.0.

```bash
pkg-config --modversion libcrypto
make provider
make provider-full
make provider-reference
```

Compile [the provider](./openssl.c) separately, link libcrypto and define `BISCUITS_WITH_P384` for every translation unit including the provider. See the [Makefile](../Makefile) for compiler flags. Keep `BISCUITS_IMPLEMENTATION` in one application file.

The `provider` target enables P-384. The `provider-full` target adds `BISCUITS_WITH_P256` for interoperability. Apply that flag consistently in addition to `BISCUITS_WITH_P384`. Building the full provider does not change the default request policy.

## Choose a profile

Start with `bs_request_default()`. Set `request.root.alg` to `BS_ALG_SECP384R1` for a 49-byte compressed P-384 root. Use `BS_ALLOW_P384` as the global mask for P-384 alone. For a 33-byte compressed P-256 root set `BS_ALG_SECP256R1` and explicitly include `BS_ALLOW_P256` in the mask. For mixed chains, explicitly include each permitted algorithm. The external mask further restricts third-party signatures. The default request still permits only Ed25519.

Use `bs_verify_and_authorize` for algorithm policy and revocation. The lower-level parser and verifier assume an Ed25519 root. The low-level identifier accessor returns only the transmitted signature. The request API checks both ECDSA revocation identifiers against your list. Supply trusted opaque byte strings for every entry.

OpenSSL initialization and processing errors can produce `BS_ERR_PROVIDER`. Key validation and signature mismatches can produce `BS_ERR_SIGNATURE`. Both require refusal. The status is not a precise OpenSSL diagnostic.

## Qualification limits

The P-384 build matches 52 of 54 upstream 7.0.0 validations and explicitly rejects two P-256 cases. The full build matches all 54 validations. The [Rust comparison](../tests/conformance/provider.rs) also exercises P-384 and P-256 roots, open and sealed proofs, mixed chains, policy rejection and revocation. It creates temporary test keys on each run. The reference executable uses the checked crate and its lock file.

OpenSSL uses its own heap and stack outside the caller's arena. On macOS arm64 with the P-384 build, Clang at `-O2` and OpenSSL 3.5.10, the largest provider adapter frame measured 272 bytes, plus 80 bytes in its key importer. Those figures exclude libcrypto and the calling code. The full provider has no fixed memory bound. The core stack and allocation checks cover the default build. Measure linked code and peak memory on each target.
