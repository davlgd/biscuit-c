# Memory and execution limits

The host supplies a root key, trusted request facts, a policy and writable storage. Treat all token bytes and decoded sizes as untrusted. C does not enforce the lifetime rules below.

## One-call authorization

Initialize a `bs_request` with `bs_request_default()`. Keep its inputs, function list, context and every string returned or interned by a function valid throughout the call. A callback must release its references to arguments before it returns. If names repeat, the first registered function wins.

The application supplies the trust root and trusted Datalog. Never build policy source by concatenating untrusted request text. An Ed25519 identifier is 64 bytes. Pass ECDSA identifiers as DER bytes when using the [provider](../providers/README.md). Check the list against a trusted source before passing it. An empty list disables this check. Each block costs up to one comparison per entry for Ed25519 or two for ECDSA. The provider computes a second identifier once per ECDSA block if the list is nonempty and the primary has no match.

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

### Sample measurements

On macOS arm64 at the [v0.2.0 revision](https://github.com/davlgd/biscuits.h/commit/a6612e0139c1e79bcf8ecc6cfc0316be07aa5aaa) with the default pools, the maximum arena peak for the one-call API was 371,792 bytes across the two [sample suites](../tests/conformance/README.md), including the shim's registered function. The largest binary input was 2,010 bytes and the longest authorizer was 349 bytes. These maxima occurred on different requests. The shim uses a separate 1 MiB scratch buffer. The Clang stack estimate from `make stack` was 7,152 bytes, excluding host frames. These observations are specific to this build.

## Handling errors

- Check each status before reading its result. Discard partial state on failure.
- Arena allocation returns a null pointer on failure. Subsequent allocations fail until reset.
- A pool can return `BS_ERR_NOMEM` even when some arena bytes remain.
- Treat writer overflow as a failed rendering. Discard the entire output.
- Never grant access after an error, a denial or a missing policy.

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
