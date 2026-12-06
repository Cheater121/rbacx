# Decision reasons

| Reason                    | Meaning                                           |
|---------------------------|---------------------------------------------------|
| `matched`                 | A permit rule matched                             |
| `explicit_deny`           | A deny rule matched                               |
| `condition_mismatch`      | Condition evaluated to False                      |
| `condition_type_mismatch` | Incompatible types in a condition                 |
| `condition_depth_exceeded` | Condition nesting depth exceeds `MAX_CONDITION_DEPTH` (50); rule skipped, fail-closed |
| `resource_mismatch`       | Resource type/id/attrs didn't match               |
| `action_mismatch`         | Action not in rule's action list                  |
| `no_match`                | No rule matched                                   |
| `obligation_failed`       | Permit-side obligation was not satisfied or its verification failed |
| `invalid_policy`          | A rejected policy replacement left Guard in `INVALID` state |
| `stale_policy`            | Policy source is stale with deny-on-error, or exceeded `max_staleness` |
| `acl_revision_unavailable` | ReBAC ACL revision source failed or returned an invalid token |
| `acl_revision_changed`   | ReBAC ACL revision kept changing across bounded evaluation retries |
| `invalid_effect`          | A rule has a missing or invalid effect (runtime evaluator) |
| `invalid_condition`       | A rule has an unknown or malformed condition operator |
| `invalid_resource`        | A rule has an invalid resource selector |
| `invalid_algorithm`       | A PolicySet has an unsupported combining algorithm |

When default `Guard` validation is enabled, malformed policy data is
rejected at construction/update time rather than producing one of the raw
evaluator's `invalid_*` decision reasons.

Operators include: `hasAll`, `hasAny`, `before/after/between`, plus standard comparisons.

---

## RuleTrace.skip_reason

When `explain=True` is passed to any evaluation method, each skipped rule's
`RuleTrace.skip_reason` uses the same vocabulary as `Decision.reason`:

| `skip_reason`               | When set                                                  |
|-----------------------------|-----------------------------------------------------------|
| `"action_mismatch"`         | Rule's `actions` list does not include the requested action |
| `"resource_mismatch"`       | Rule's `resource` constraint did not match                |
| `"condition_mismatch"`      | Rule's `condition` evaluated to `False`                   |
| `"condition_type_mismatch"` | Condition compared incompatible types                     |
| `"condition_depth_exceeded"`| Condition nesting exceeded `MAX_CONDITION_DEPTH`          |

`skip_reason` is `None` when `matched=True`.
