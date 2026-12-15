# AGENTS.md

Read the [README](./README.md) for scope and [CONTRIBUTING](./CONTRIBUTING.md) for editing, checks and the AI policy. Work in English in the repository.

## Design constraints

Read the [memory contract](./docs/SAFETY.md) before touching C. Treat ownership, bounds and failure behaviour as part of the interface. Preserve the C99 consumer build while testing modern C modes. Keep compiler extensions behind a tested fallback.

- Give every borrowed span an owner and an expiry point.
- Check sizes, narrowing and alignment before allocation or access.
- Keep temporary pointers inside their arena mark. Reset invalidates all arena views.
- Account for stack, arena space and evaluation work separately.
- Keep assertions diagnostic. Validate input in release builds.
- Never grant access on a failed status, missing policy or unsupported algorithm.

## Review and release

1. Take one issue from the active milestone and state its acceptance tests.
2. Follow the [editing workflow](./CONTRIBUTING.md#edit-the-library). Test the generated header.
3. Run the [checks](./CONTRIBUTING.md#check-your-change) and report any unavailable tools.
4. Request an adversarial review after each substantive C change and before merging.
5. Give the reviewer the exact revision, changed contracts and test evidence.
6. Resolve each objection or record the disagreement. Ask the reviewer to check the revised diff.
7. Record explicit agreement on the final revision before merging. Silence and a passing CI run do not establish agreement.
8. Check the integrated revision and every milestone issue before tagging it.

Use draft pull requests for CI. Keep reports of suspected security defects private. Follow [SECURITY.md](./SECURITY.md).

## Boundaries

Keep personal settings and scratch files out of commits. Work locally unless the user has authorized remote changes. Preserve unrelated work and existing tags. Stop publication when review or CI remains unresolved.
