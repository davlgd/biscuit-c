# Application API baseline for 0.6.0

Use 0.6.0 as a source reference for new integrations. The [release issue](https://github.com/davlgd/biscuits.h/issues/12) records the exact candidate and review decisions. The project remains experimental. The maintainer will decide when to consider 1.0.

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
| P-384 provider | `BISCUITS_WITH_P384` | Explicitly include `BS_ALLOW_P384` |
| P-256 interoperability | Both `BISCUITS_WITH_P384` and `BISCUITS_WITH_P256` | Explicitly include `BS_ALLOW_P256` |

For the last two rows, link the [OpenSSL adapter](../providers/README.md) with the same flags. Allow every required signer and proof key, including Ed25519 only when permitted. The external mask can narrow this selection. An unavailable or forbidden algorithm fails the request.

## Remaining decisions

The [qualification report](./QUALIFICATION.md) describes the tested profiles. A future stable release needs a decision on compatibility commitments, target platforms, Datalog coverage and the scope of independent assurance. The two reviews for this milestone are agent reviews. There has been no external audit. None of these algorithms offers post-quantum protection.
