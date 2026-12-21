# Application API and migration

Version 0.6.0 established the application API baseline. The [release issue](https://github.com/davlgd/biscuit-c/issues/12) records the exact candidate and review decisions. The project remains experimental. Earlier upgrade sections describe historical defaults. The maintainer will decide when to consider 1.0.

## Upgrade from 0.10.0 to 0.11.0

The GitHub repository is now `davlgd/biscuit-c`. Replace `biscuits.h` with
`biscuit.h` and change every `BISCUITS_` option to `BISCUIT_`, including
`BISCUIT_IMPLEMENTATION`, all provider options and compiler flags.
Remove stale copies and rebuild every translation unit. Known old options
produce a compilation error. The `BS_` constants and `bs_` functions keep
their names. Older sections below use the spelling of their release.

Use `bs_decision_allows` on a one-call decision. Diagnostic labels contain
no request data. The storage shortfall refers to one reservation only.
Keep pool counts separate from arena bytes and reserve headroom.

## Upgrade from 0.9.0 to 0.10.0

Rebuild every translation unit. Full ref10 is now the standard bundled Ed25519 implementation. Use `BISCUITS_REF10_COMPACT` for smaller tables or `BISCUITS_TWEETNACL` to retain the previous verifier. `BISCUITS_REF10` is still accepted. The explicit width switches work on their own. Never combine legacy, ref10 and external providers for Ed25519. The compiler rejects conflicting selections. On a target without arithmetic signed shifts and 32-bit two's complement int, select an external implementation compatible with the target.

Review the [acceptance differences](#upgrade-from-070-to-080) before upgrading. An input accepted by the older verifier may now fail. Never retry a rejection under another profile. The [0.9.0 board measurements](./ESP32-C5.md) found an extra 45,088 bytes of application flash for full ref10 over TweetNaCl. Recheck storage on your target.

### Source changes

`bs_request`, `bs_arena`, `bs_world` and `bs_symtab` grew. Do not mix objects built against earlier headers. Use `bs_request_default()` and the public initialization functions. The existing `bs_decision` and one-call entry point keep their signatures and semantics. Exceeding the solver's binding capacity now reports `BS_ERR_LIMIT` and ends evaluation.

Pass trusted request facts through `request.context` and `context_count`. This example supplies the operation independently of the policy text.

```c
bs_value op = {0};
op.kind = BS_T_STRING;
op.as.data = bs_span_make("read", 4);
bs_context_fact fact = {bs_span_make("operation", 9), &op, 1};
request.context = &fact;
request.context_count = 1;
bs_diagnostics info;
bs_decision decision = bs_verify_and_authorize_ex(&request, storage, capacity, &info);
```

Names, arrays and byte ranges stay alive and immutable until return. Each fact uses one fact slot, its own run of terms and any new symbols. Strings, bytes, integers, unsigned dates in seconds, boolean values 0 or 1 and null are supported. Each entry has authorizer origin. Only the application chooses predicate names and authoritative values. A value is data even if it contains quotes or a zero byte.

Use `bs_verified_revocation_id(&request, block, storage, capacity, &id)` with a separate `bs_revocation_id id`. It validates the chain and proof under the configured root, limits and algorithm masks and copies the zero-based block's primary signature. It neither evaluates policy nor applies the revocation list. Check `BS_OK` before using `bs_span_make(id.bytes, id.length)`. The ID survives input and scratch reuse. Its span borrows the ID. The provider continues to match alternative ECDSA encodings during authorization.

## Upgrade from 0.8.0 to 0.9.0

Replace the header and rebuild all translation units. Only the version constants changed in the distributed header. The [ESP32-C5 harness](../examples/esp32c5/README.md) is a separate example. The default verifier, pool sizes, application API and ref10 switches are unchanged.

## Upgrade from 0.7.0 to 0.8.0

Replace the header and rebuild all translation units. TweetNaCl remains the default. The application API, pool sizes and algorithm policy are unchanged. To enable the faster standalone implementation, use the same defines throughout your build.

```sh
cc -std=c99 -O2 -I. -DBISCUITS_REF10 examples/authorize.c -o authorize
./authorize
```

| Flags in addition to `BISCUITS_REF10` | Effect |
| --- | --- |
| None | Use 51-bit limbs when pointers exceed 32 bits and the compiler exposes 16-byte integers. Otherwise use 25/26-bit limbs. |
| `BISCUITS_REF10_25` | Force 25/26-bit limbs. |
| `BISCUITS_REF10_51` | Force 51-bit limbs. Requires compiler support for `__uint128_t` and `__SIZEOF_INT128__ == 16`. |
| `BISCUITS_REF10_COMPACT` | Omit the large fixed-base table. Use TweetNaCl for deriving the open proof's public key and ref10 for verification. Works with either width. |

All switches are presence flags. Omit a flag to disable it. Ref10 requires 32-bit two's complement `int` with arithmetic signed right shifts. Select at most one explicit width. The build rejects ref10 options without `BISCUITS_REF10` and rejects combining ref10 with `BISCUITS_NO_BUNDLED_CRYPTO`. The external provider remains available separately.

**Compatibility.** Ref10 requires canonical public key encodings and checks the signature point for small order before the verification equation. The historical verifier checks the decoded public key for small order and compares the recomputed signature point. Both enforce scalar canonicality. Identical sample results do not imply identical acceptance for all encodings. Validate representative tokens and rejection behaviour before enabling this profile. A failed verification ends the operation. Never retry a rejected signature with another profile.

The [qualification report](./QUALIFICATION.md#080-standalone-ref10) separates flash, stack and working storage. The existing [tiny settings](./SAFETY.md#tiny-profile) are independent of this choice.

## Upgrade from 0.6.0 to 0.7.0

Replace the header and rebuild all translation units. Existing requests keep the same defaults and bundled Ed25519 arithmetic. There are two independent opt-ins.

- For smaller pools, select `bs_limits_tiny()`. Read the [32 KiB example](./SAFETY.md#tiny-profile) before changing any compile-time limits. They apply to all requests in the build.
- For applications already linking libsodium, compile the [external adapter](../providers/README.md#ed25519-with-libsodium). It adds stack use and a limit on each signed message. Keep the default build if you need a single file with no external library.

## What to build against

The reference path uses [bs_request and bs_decision](../src/20_api.inc) with `bs_request_default()`, `bs_limits_default()` or `bs_limits_small()`, `bs_span_make()` and `bs_verify_and_authorize()`. The [example](../examples/authorize.c) verifies a sealed sample with a trusted public key. The [consumer test](../tests/build/consumer.c) checks linkage from a separate translation unit.

Use the initializer functions and named fields. Rebuild all translation units with the same header and configuration. Pin a revision for reproducible builds. The project makes no binary layout guarantee. Before 1.0, advanced parsing, evaluation, provider and diagnostic interfaces can change. Review migration notes on each upgrade.

## Upgrade from earlier snapshots

1. Replace the header and regenerate library objects. Define `BISCUITS_IMPLEMENTATION` in one translation unit. Keep your own request storage disjoint from all inputs.
2. If you already call `bs_verify_and_authorize` from 0.5.0, keep the same request and result handling. The 0.6.0 build rejects zero depth, zero blocks and configurations above the 63-block ceiling. The authority counts as one block.
3. If you use separate parse, verify and evaluation calls, move trusted facts and policies into `request.authorizer`. Supply a binary token, root algorithm, root key and a revocation list. The request API accepts named external functions. An empty list skips revocation checks.
4. Set `max_token_bytes`, `max_blocks` and the algorithm mask explicitly for your workload. Measure the [pool and stack budgets](./SAFETY.md#measured-profiles) before reducing buffer sizes.
5. Compare status codes by name. Diagnostic strings can change. For example, `BS_ERR_NOMEM` covers insufficient arena, pool or output storage.
6. Read the returned decision by value. Grant only when `status == BS_OK` and `kind == BS_DECISION_ALLOW`. Only inspect the policy index when `has_policy` is set. The lower-level `BS_VERDICT_ALLOW` belongs to a different type and has a different value.
7. If you need individual failed check texts, keep the detailed API. Enforce verification and revocation separately, retain all borrowed data until rendering is complete and use private tables for third-party blocks.

## Algorithm profiles

| Profile | Build flags | Permitted algorithms in the request |
| --- | --- | --- |
| Default | None | Ed25519 by default |
| External Ed25519 | `BISCUITS_NO_BUNDLED_CRYPTO` and the libsodium adapter | Ed25519 by default |
| P-384 provider | `BISCUITS_WITH_P384` | Explicitly include `BS_ALLOW_P384` |
| P-256 interoperability | Both `BISCUITS_WITH_P384` and `BISCUITS_WITH_P256` | Explicitly include `BS_ALLOW_P256` |

For the last two rows, link the [OpenSSL adapter](../providers/README.md) with the same flags. Allow every required signer and proof key, including Ed25519 only when permitted. The external mask can narrow this selection. An unavailable or forbidden algorithm fails the request.

## Remaining decisions

The [qualification report](./QUALIFICATION.md) describes the tested profiles. A future stable release needs a decision on compatibility commitments, target platforms, Datalog coverage and the scope of independent assurance. The two reviews for this milestone are agent reviews. There has been no external audit. None of these algorithms offers post-quantum protection.
