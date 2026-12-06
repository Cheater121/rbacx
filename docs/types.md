# Types

Type semantics used during policy evaluation.

## Default in RBACX 2.0.0

**`Guard(policy)` uses `strict_types=True` by default.** This is a deliberate
breaking security change from RBACX 1.x, where the default was lax.
Mismatched runtime types should not silently grant authorization; for example,
Python considers `True == 1`, but RBACX strict equality treats those as
incompatible types.

Applications that explicitly require old coercion behavior can still construct
`Guard(policy, strict_types=False)`. Review those uses before migrating: using
lax mode may grant requests that strict mode would deny.

## Modes

- **Strict (default).** `Guard(policy)` or `Guard(policy, strict_types=True)`.
  Equality conditions require operands to have the same Python type;
  resource selectors match without string coercion; time conditions require
  timezone-aware `datetime` request operands and timezone-qualified ISO 8601
  policy literals. `__strict_types__=True` is included in
  the evaluation environment.
- **Lax (explicit opt-out).** `Guard(policy, strict_types=False)` preserves the
  pre-2.0 comparison and date-parsing rules. Some resource selectors compare
  stringified values, condition equality follows Python's normal `==`, and
  time operators accept ISO strings and numeric epochs. Lax mode does **not**
  inject the strict flag into the evaluation environment.

## Resource matching

| Field / check | Lax (`strict_types=False`) | Strict (default) |
| --- | --- | --- |
| `resource.type` | Compared using `str(value)` | Same value **and** runtime type |
| `resource.id` | Compared using `str(value)` | Same value **and** runtime type |
| `resource.attrs[k] == v` | Stringified comparison | Same Python type **and** equal value |
| `resource.attrs[k] in [...]` | Stringified membership | Candidate must have the same Python type |

For strict matching, `"1"` is different from `1`, `True` is different from
`1`, and `1` is different from `1.0`. Normalize input types at the application
boundary instead of relying on implicit coercion.

## Condition operators `==` and `!=`

- **Both modes:** operands must be **present** and **non-null**. Missing
  attributes or explicit `null` (`None`) cause `ConditionTypeError`, treated
  as a non-match with `reason="condition_type_mismatch"`, even within `not`.
- **Strict (default):** both operands must have the same Python type. For
  example, `True` versus `1`, and `1` versus `1.0`, produce
  `ConditionTypeError`; neither operator can authorize on that mismatch.
- **Lax:** equality uses ordinary Python semantics *for valid operands*.
  `True == 1` is `True` in lax mode, whereas `"1" == 1` is still `False`
  because Python does **not** coerce those types for ordinary equality.

Resource type/id/attribute matching returns `False` on a strict mismatch,
whereas invalid equality operands are reported as condition type mismatches.

## Time operators

Operators: `before`, `after`, `between`.

- **Strict (default):** values obtained from request/context attributes must
  already be timezone-aware `datetime`. A **literal in a JSON policy** may be
  an ISO 8601 string containing a timezone (`Z` or an explicit offset), which
  the engine parses as an explicit policy timestamp. Naive dates, numeric
  epochs and ISO strings supplied **through request attributes** cause
  `ConditionTypeError`. Dynamic ranges sourced from attributes cannot
  bypass this restriction.
- **Lax:** accepts `datetime` (naive timestamps interpreted as UTC),
  ISO 8601 strings and numeric epochs. ISO parsing can differ across Python
  runtimes; avoid depending on lax parsing for security-critical comparisons.

**Migration:** Time conditions with timezone-qualified ISO literals in
JSON policies remain supported. Applications passing string or epoch timestamps
as `Context`/resource attributes should convert them to aware `datetime`
objects before strict evaluation, or explicitly choose
`Guard(policy, strict_types=False)` as a compatibility measure.

## Cache behavior

Strict evaluations include `__strict_types__` in the environment used to
produce the HMAC-protected cache key. Lax evaluations omit it. The two modes
therefore have different logical keys; separate `Guard` instances also have
private key namespaces and secrets.

## Engine toggle

```python
from rbacx import Guard

# Default in RBACX 2.0.0: exact type matching
strict_guard = Guard(policy)

# Explicit opt-out for legacy policies only
legacy_guard = Guard(policy, strict_types=False)
```

## Authoring guidance

- Normalize subject, resource and context attribute types before evaluation.
- Supply timezone-aware `datetime` values for dynamic time attributes;
  use ISO 8601 literals with an explicit timezone in JSON policy rules.
- Review all existing `Guard(...)` construction sites during upgrade; the
  default has changed even when the policy dictionary is unchanged.
- Independently test tenant isolation, ownership, and deny paths in both
  compiled and interpreted authorization where relevant.

## FAQ

**Does strict change combining algorithms?** No. It changes value comparison
and date interpretation, not `deny-overrides`, `permit-overrides`, or
`first-applicable` semantics.

**Does strict change cache behavior?** Yes: strict mode adds an internal flag
that changes the logical cache key. This is intentional and prevents results
from being reused across modes. It does not enable caching automatically.
