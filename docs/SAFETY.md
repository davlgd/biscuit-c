# Memory and execution limits

The host supplies a root key, trusted request facts, a policy and writable storage. Treat all token bytes and decoded sizes as untrusted. C does not enforce the lifetime rules below.

## One-call authorization

Initialize a `bs_request` with `bs_request_default()`. Keep its inputs, function list, context and every string returned or interned by a function valid throughout the call. A callback must release its references to arguments before it returns. If names repeat, the first registered function wins.

The application supplies the trust root and trusted Datalog. Never build policy source by concatenating untrusted request text. An Ed25519 identifier is 64 bytes. Pass ECDSA identifiers as DER bytes when using the [provider](../providers/README.md). Check the list against a trusted source before passing it. An empty list disables this check. Each block costs up to one comparison per entry for Ed25519 or two for ECDSA. If the primary has no match in a nonempty list, OpenSSL computes a second identifier once per ECDSA block. The single-header provider instead normalizes the verified signature once and decodes and normalizes each candidate DER record for comparison. Budget this extra work per block and per entry.

`bs_verify_and_authorize` returns the status, decision, policy index when present, failed check count and arena peak by value. These survive scratch buffer reuse. Only `BS_OK` with `BS_DECISION_ALLOW` grants access. Treat `BS_DECISION_ERROR`, `BS_DECISION_REVOKED`, `BS_DECISION_NO_POLICY` and `BS_DECISION_DENY` as refusals. Use the lower-level API if you need individual check texts.

### Decode limits

`max_token_bytes` bounds the binary input before parsing. It defaults to `SIZE_MAX`. Set a smaller transport limit before buffering a request. `max_blocks` includes the authority and defaults to `BS_MAX_BLOCKS`. Larger values cannot exceed the compiled limit. Zero permits no tokens for either field. The global `algorithms` mask covers the root, chain and proof. External signers must also pass `external_algorithms`. See [algorithm policy](../SECURITY.md#cryptography).

The [Rust 7.0 limits](https://docs.rs/crate/biscuit-auth/7.0.0/source/src/token/limits.rs) also distinguish proof types, attenuation types, minimum signature version and per-block content restrictions. This API has no equivalent switches for those options. Its pool sizes and work limits apply to evaluation as a whole.

## Ownership

| Value | Owner | Keep valid until |
| --- | --- | --- |
| Binary input to `bs_token_parse` | Caller | Last use of the token and its views |
| Decoded bytes from `bs_token_parse_text` | Arena | Last use of the token |
| Datalog source and borrowed strings | Caller | Last use of the world and diagnostics |
| Tables, callback list and callback context | Caller | Last evaluation using them |
| Pools and failed-check records | Arena | Last read of the decision and diagnostics |
| Rendered bytes | Caller | Last use of the writer output |

Use separate, non-overlapping storage for input, arena and writer. Never modify input between parsing and evaluation. Give concurrent requests independent mutable state. Do not retain pointers into temporary expressions or re-enter the same world from a callback.

`bs_arena_reset` invalidates every arena allocation and clears the failure flag. It preserves the peak and does not erase the bytes. A temporary rewind also invalidates everything reserved after its mark. Release views before reuse.

## Sizing an arena

Start with ample storage. Exercise representative requests through the final authorization and diagnostic steps. Record `bs_arena_peak` after successful evaluations and keep headroom. It measures successful reservations, excluding leading alignment padding. A failed allocation cannot tell you the required size.

The capacities in `bs_limits` reserve typed pools up front. Lowering a capacity can reduce memory and reject workloads that used to fit. Symbol interning, parsing, evaluation and diagnostics also need storage. Budget the input, stack and host callbacks separately.

On targets with `uintptr_t`, initialization consumes any padding needed to align the base. Otherwise, supply a base aligned to `BS_ALIGN_MAX`. Alignment alone does not establish a C object's effective type. Follow the target compiler's aliasing rules when providing storage. The project build uses `-fno-strict-aliasing`.

### Measured profiles

Use `request.limits = bs_limits_small()` to reduce pool sizes. This profile reserves 320 terms, 256 operations, 64 each of expressions, predicates, symbols, facts, rules and checks, and 8 policies. Iteration and work limits stay at their defaults. Tight pools can reject valid requests. The default profile is unchanged.

Run `make profiles CC=clang` from the project root. Both profiles replay both [Ed25519 suites](../tests/conformance/README.md) with one registered host function. Each matched 48 and 50 expected decisions respectively. The largest input was 2,010 bytes and the longest authorizer was 349 bytes. These maxima occurred on different requests.

| macOS arm64, Apple Clang 21 at -O2 | Default | Small |
| --- | ---: | ---: |
| Scratch buffer | 1,048,576 B | 65,536 B |
| Peak over either suite | 371,792 B | 55,728 B |
| Sealed example peak | 358,320 B | 42,256 B |
| Direct library stack estimate | 6,336 B | 6,336 B |

`make stack` combines compiler frame sizes and a direct call graph at the same optimization level. Both pool configurations use the same compiled functions. Treat this number as an estimate. It excludes host code, interrupt frames and the [optional provider](../providers/README.md). Compiler settings and architecture change it.

### Standalone ref10

The [standard and compact profiles](./MIGRATION.md#upgrade-from-090-to-0100) use the same request pools. Their field elements, points and hash state are fixed-size local objects. The precomputed tables are read-only. Check where the linker places them on the target. All bundled profiles stream up to `BS_MAX_SIG_PARTS` message fragments without a variable-size stack buffer. Their total length plus 64 bytes must fit in the SHA-512 byte counter. The separate libsodium adapter has its own message limit. See [measurements and limitations](./QUALIFICATION.md#080-standalone-ref10).

### Tiny profile

For constrained applications, `bs_limits_tiny()` selects 224 terms, 152 operations, 48 expressions, 32 predicates, 16 extra symbols, 32 facts, 44 rules, 44 checks and 8 policies per request. Iteration and work budgets keep their default values. A pool can fill up even with unused bytes in the arena.

The tested 32 KiB configuration combines those pools with **two build settings**. Compile the implementation with `-DBS_PARSE_SCRATCH=32 -DBS_RE_MAX_INSTS=64`. The first shrinks temporary parser arrays, including predicate arguments and expression operations. The second limits the compiled regular expression program to 64 instructions. These settings affect all requests in that build, even with other pool profiles. The default build keeps 128 scratch entries and 256 regex instructions. The limits function alone does not guarantee a 32 KiB fit.

```c
bs_request request = bs_request_default();
request.limits = bs_limits_tiny();
```

Run `make tiny CC=clang` or `make sodium CC=clang` for the external provider. On macOS arm64 with Apple Clang 21 at -O2 the bundled example peaked at 22,864 bytes. Both implementations matched 48 of 48 in-scope specification outcomes and 50 of 50 in-scope 7.0 outcomes, with a peak of 31,536 bytes in each suite. This leaves 1,232 bytes in an aligned 32 KiB buffer for these samples. The suites overlap. Measure other inputs independently and allow extra space for alignment, the caller, stack and provider.

Treat any failure as a refusal. In particular, an exhausted arena or typed pool can return `BS_ERR_NOMEM`. A predicate with 33 arguments or a regex requiring more than 64 instructions exceeds the reduced build's limits. The request tests check both errors, a buffer one byte below the measured allocation peak and a subsequent successful reuse.

The [ESP32-C5 measurements](./ESP32-C5.md) separate the fixed arena allocation, its peak reservation, free internal heap and unused task stack. Keep the 32 KiB arena budget when reproducing that test. Two example tokens cannot establish a smaller general limit.

### Micro profile

Run `make micro CC=clang`. Use `bs_limits_micro()` with all three settings `-DBS_PARSE_SCRATCH=16 -DBS_RE_MAX_INSTS=48 -DBS_MAX_BINDINGS=16`. These settings affect the whole build. The pools reserve 220 terms, 144 operations, 42 expressions, 30 predicates, 10 extra symbols, 30 facts, 41 rules, 40 checks and five policies. Iteration and work limits keep their default values. On macOS arm64 both Ed25519 suites peaked at 28,168 bytes in an aligned 28 KiB arena. That leaves 504 bytes for these examples. Smaller programs can still exceed individual limits. Keep the 32 KiB profile when the extra capacity matters.

### Portability checks

The [example](../examples/authorize.c) reads a 390-byte fixture into a separate 4,096-byte host buffer. The two policy texts occupy 70 and 72 bytes before terminators. Its request and decision occupy 216 and 32 bytes respectively on arm64. Compile with `BS_TEST_REPORT` to print the values and with `BS_TEST_SMALL` to select the reduced pools.

- `make example32 CC=gcc` on Linux requires multilib and executes both binaries on a compatible kernel.
- `make example-wasm` uses Zig 0.14.1 as the C compiler and Wasmtime 51.0.0 as the runtime. Only the sample directory is preopened.

Both targets check read and write decisions for each profile and report pointer width, arena alignment, input, policy, request, decision and peak. In the pre-0.10.0 qualification on wasm32-wasi the 4-byte pointer ABI used 8-byte arena alignment, a 104-byte request and a 24-byte decision. The example used 281,836 bytes with defaults and 32,588 bytes with small pools. With 0.10.0, a wasm32-wasi compile-time check gives 112 bytes for the request and 24 for the decision. The CI log records Linux i386 measurements. Neither run covers a physical microcontroller or the full corpus on that target.

## Handling errors

- Check each status before reading its result. Discard partial state on failure.
- Arena allocation returns a null pointer on failure. Subsequent allocations fail until reset.
- A pool can return `BS_ERR_NOMEM` even when some arena bytes remain.
- Treat writer overflow as a failed rendering. Discard the entire output.
- Never grant access after an error, a denial or a missing policy.

### Inspect a decision

Use [the extended request API](./MIGRATION.md#source-changes) for an optional separate diagnostic output. It is overwritten on every call. Read `stage` with the status and decision kind. The block index is valid only when `has_block` is set. `arena_capacity` excludes leading alignment loss. For a known allocation failure, `pressure` gives the resource, capacity and first unsatisfied end position in bytes for the arena or slots for a pool. Overflow saturates at `SIZE_MAX`. A symbol capacity includes seeded symbols. A first failure is only a lower bound. Keep checking the result after resizing. A zero resource means no specific allocation failure was attributed. Execution and compile-time limits can return `BS_ERR_LIMIT` instead.

## Bounded work

Nested terms and closures use explicit stacks. The default `BS_MAX_DEPTH` is 16. The default block limit is 63 including the authority. Origin masks reserve one bit for the authorizer.

Use `bs_limits_default()` as a starting point. Pass the desired iteration count to `bs_authorize` explicitly. The step budget covers joins, opcodes, comparisons, duplicate checks and regex matching. It is an implementation-specific work counter. It does not impose a wall-clock deadline or account for host callbacks.

## What the checks cover

| Constraint | Evidence | Review still needed |
| --- | --- | --- |
| No library heap calls | Undefined symbols in the compiled object | Borrowed data and host code |
| No recursive library calls | Direct call graph and indirect call sites | Callbacks and re-entry |
| Bounded loops | Pool limits, depth tests and step counter | New loops and resource costs |
| Confined pointer arithmetic | Selected source patterns and allowlist | Indexing, object lifetime and alignment |
| Minimal C runtime | Symbol allowlist | Target-specific compiler helpers |

The [invariant checker](../tools/check_invariants.py) allows compiler equivalents such as `bzero` and `bcmp`. Its source scan cannot establish that all accesses are in bounds.

The [stack report](../tools/stack_usage.py) combines compiler frame sizes and a call graph. The build checks an 8 KiB ceiling on the measured library paths. Include caller frames, interrupts and external functions in a device budget.

## Review checklist

1. Identify each owner, lifetime, capacity and invalidation point in the changed path.
2. Check input-derived sums and products with `bs_size_add` and `bs_size_mul`. Validate before narrowing.
3. Prove alignment and remaining length before access. Use spans and cursors for wire data.
4. Check every allocation before use. Keep error paths valid without assertions.
5. Exercise empty, exact-fit, exhausted and reset states. Include the portable arithmetic build.
6. Explain bounds on nesting, work and stack. Review any new allowlist entry separately.
7. Compare protocol changes with the [pinned specification](../vendor/biscuit-spec) and both [sample suites](../tests/conformance/README.md).

The [contribution guide](../CONTRIBUTING.md#check-your-change) lists the commands. A passing run establishes evidence for that revision, build and test corpus only.

## Sealed delegation

The optional helper verifies first-party Ed25519 chains with v0 or v1 signatures, no root id, one to seven input blocks and a canonical trailing open proof. The new block always uses signature version 1. This profile requires a trust policy that permits v0 parents. Reject use under stricter policies. The compiled block limit must also accommodate the child. Signatures are checked before delegation. No Datalog evaluation takes place during delegation.

Input plus 160 bytes must fit the 8192-byte envelope and the supplied output. Provide separate arena storage for chain parsing and verification. The implementation uses it twice, once for each chain. Supply at most 256 Ed25519 revocation identifiers of length 64. A matching identifier returns BS_ERR_DISABLED. Only BS_OK returns a usable length. The result holds no pointers. A callback error or an invalid signature must abort the operation.

Keep all inputs immutable, separate from the arena and output for the whole call. The enabled feature checks disjointness with uintptr_t on flat address systems. The trusted callback signs each exact concatenation synchronously. It must not retain pointers, log material, reenter the request or alter buffers. Erase provider-side private copies before returning. Protect the parent and seed, never transmit them with the child, and use the platform's secure erasure function after their last use. The original holder can still delegate from the parent. Do not rely on the child to revoke that capability.
