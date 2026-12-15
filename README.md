# biscuits.h

biscuits.h verifies [Biscuit](https://www.biscuitsec.org/) tokens and evaluates authorization policies in C. It targets gateways and embedded applications that need offline decisions with a fixed memory budget.

You ship one header. The library uses the buffer you provide for working storage and needs no external cryptographic library.

**Experimental.** Use this build for evaluation. It verifies Ed25519 signatures and loads Datalog block versions 3.0 through 3.3. It cannot issue or attenuate tokens, verify ECDSA signatures or provide post-quantum protection. Read the [security policy](./SECURITY.md) before choosing a signing algorithm.

The [regular expression engine](./src/125_regex.inc) matches bytes. It omits counted repetitions and named character classes. Check [sample coverage](./tests/conformance/README.md) for the limits of compatibility.

## Requirements

Use a C99 compiler with fixed-width integers and the standard memory functions. The example uses Git and a POSIX shell. Building from the header alone requires neither Python nor a Protobuf compiler.

## Quick start

Run the [authorization example](./examples/authorize.c) with a sealed token from the official sample suite.

```bash
git clone --recurse-submodules https://github.com/davlgd/biscuits.h.git
cd biscuits.h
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

Copy [biscuits.h](./biscuits.h) into your project. Define `BISCUITS_IMPLEMENTATION` in exactly one C source file.

```c
#define BISCUITS_IMPLEMENTATION
#include "biscuits.h"
```

Include the header normally in other files. Keep the same configuration macros across translation units.

## Using the library

1. Give each concurrent evaluation its own arena and keep the input alive.
2. Verify the token against a root public key from your application.
3. Apply your revocation policy and load the token's facts, rules and checks.
4. Add trusted request facts and policies, then evaluate the decision.

Grant access only when `bs_authorize` returns `BS_OK` and the verdict is `BS_VERDICT_ALLOW`. A valid signature alone says nothing about the requested operation.

- [Public API and lifetime contracts](./src/20_api.inc)
- [Memory sizing, error handling and portability](./docs/SAFETY.md)
- [Test results and compatibility with biscuit-auth 7.0.0](./tests/conformance/README.md)

## Size

These figures describe the generated source. Measure the [compiled object and stack](./CONTRIBUTING.md#check-your-change) on your target.

<!-- metrics:begin -->
```text
header        11289 lines
header       357831 bytes
```
<!-- metrics:end -->

## Support

Ask a question or report a bug in [GitHub Issues](https://github.com/davlgd/biscuits.h/issues). For sensitive reports, follow the [private reporting instructions](./SECURITY.md#reporting-a-vulnerability).

## Contributing

Read the [contribution guide](./CONTRIBUTING.md) for setup, checks and review. Coding agents should also read [AGENTS.md](./AGENTS.md).

## License

biscuits.h uses the [Apache License 2.0](./LICENSE). The [cryptography notes](./SECURITY.md#cryptography) describe the public domain code adapted from TweetNaCl.
