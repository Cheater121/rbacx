# Deprecation Policy

We follow **Semantic Versioning** and aim to minimize upgrade pain.

## Removal timeframe for deprecated items

Once something is marked `Deprecated`, removal will happen **no earlier** than:
- **two minor releases** (e.g. deprecated in `1.3.x` → earliest removal in `1.5.0`), **or**
- **six (6) months** from the announcement date — **whichever is later**.

## How we announce deprecations

- Runtime `DeprecationWarning` where feasible (with a suggested alternative).
- Changelog entries with **introduced / deprecated / removed** versions.
- Documentation notes and migration hints.
- Where possible, shims/redirected imports kept for the whole grace period.

## Non‑negotiable guarantees

- Stability of **public imports from the root package** `rbacx` (see `API_STABILITY.md`).
  Any change here goes **through deprecation** with a proper transition period.

## Exceptions

Critical security fixes may require immediate behavior changes.

## Upgrade from 1.x to 2.0.0

The public root imports remain available. This major release nevertheless
intentionally tightens authorization behavior and defaults in security-sensitive
situations. Some of these fixes were introduced together, without a separate
intermediate deprecation release; there are no deprecated-API removals hidden
behind this change. Review the [2.0 migration guide](docs/migration_1_to_2.md)
and test production policies before upgrading.
