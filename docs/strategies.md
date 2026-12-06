# Authorization Strategies: RBAC, ABAC, ReBAC

There are the three strategies supported by RBACX.

## RBAC (Role-Based Access Control)

* **Concept.** Users are assigned roles; roles grant permissions.
* **Use when.** Stable, bounded sets of duties (e.g., back-office roles).

## ABAC (Attribute-Based Access Control)

* **Concept.** Policies evaluate attributes of subject, resource, action, and environment.
* **Use when.** Dynamic, fine-grained rules (ownership, time, location, device posture).

## ReBAC (Relationship-Based Access Control)

* **Concept.** Permissions derive from relationships between subjects and resources (Zanzibar-style).
* **Use when.** Collaboration graphs, sharing models, delegation, inheritance chains.
* See `docs/rebac/*` for detailed guides.

## Combining policy decisions

A PolicySet combines child decisions using `deny-overrides` (default),
`permit-overrides`, or `first-applicable`. All three names may be supplied in
lowercase; the runtime also accepts case-insensitive spellings.

**Security:** a typo or unsupported `algorithm` does not fall back to
`permit-overrides`. RBACX checks the combining algorithms of the entire nested
policy tree before evaluating child rules. An invalid, empty, null, or non-string
algorithm results in `deny` with `reason="invalid_algorithm"`. No permit from
another child can override this configuration error. Fix invalid values in
policy files rather than relying on a permissive default.

**Required effect:** every individual rule must declare `effect`
(`permit` or `deny`). A missing or malformed effect makes the *whole* policy
(or nested PolicySet) return `deny` with `reason="invalid_effect"`, even if an
earlier valid permit might otherwise short-circuit evaluation. No rule is
implicitly treated as permit. Run `rbacx lint` to locate `INVALID_EFFECT`
issues before deploying a policy.

**PolicySet validation:** the JSON Schema accepts an optional `id` on
child policies (used for `policy_id` decision metadata) and recursively nested
PolicySets. Each child contains either `rules` or `policies`, not both.
Use `rbacx validate --policyset` on the complete document before deployment.

**Default Guard validation:** malformed policy data is rejected with
`PolicyValidationError` when the policy is supplied or replaced. The
`invalid_algorithm` and `invalid_effect` decision reasons above refer to
lower-level evaluation when validation is bypassed. See
[policy loading](policy_loading.md) for `INVALID` state and recovery.
