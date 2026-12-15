# Fuzz targets

The [build guide](../CONTRIBUTING.md#check-your-change) lists the required tools and CI command. The smoke run seeds a shared corpus from the pinned specification. Each target enables assertions, AddressSanitizer and UndefinedBehaviorSanitizer.

| Target | Scope |
| --- | --- |
| [Base64url](./fuzz_base64.c) | Text decoding and binary parsing |
| [Parser](./fuzz_parse.c) | Container structure and revocation identifiers |
| [Printer](./fuzz_print.c) | Tables, terms, expressions and block rendering |
| [Verifier](./fuzz_verify.c) | Signature chain and final proof |

The [dictionary](./biscuits.dict) contains common wire encodings. Each target runs for the configured duration. The same duration can yield very different execution counts.

These targets do not run the full Datalog authorizer. A smoke run covers only the paths it reaches. Keep reports and inputs containing sensitive data private under the [security policy](../SECURITY.md).
