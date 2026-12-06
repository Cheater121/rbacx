# Policy authoring guide

This guide outlines how to write clear and maintainable RBAC/ABAC/ReBAC policies.

## Core concepts

* **RBAC** – users get **roles**, roles carry **permissions**. Keep roles stable, map users to roles dynamically.
* **ABAC** – decisions come from evaluating **attributes** of subject, resource, action, and environment against **rules**.
* **ReBAC** – decisions can depend on **relationships** between a subject and a resource (e.g., *user —owner→ document*). Relationships are typically managed in a graph/tuple store and checked via a `RelationshipChecker` port. See *Relationship conditions* below for policy syntax.
* **Combining algorithms** – `deny-overrides`, `permit-overrides`, `first-applicable`. Choose the one that matches your risk posture.

**Invalid algorithms:** PolicySets accept only these three algorithm names.
When omitted, the algorithm defaults to `deny-overrides`. An explicitly invalid
value (including a typo, an empty string, `null` or a non-string value) makes
the **entire PolicySet** return `deny` with `reason="invalid_algorithm"`, even
if the invalid value is buried in a nested policy or a later child that would
otherwise be skipped by an earlier permit. Correct the policy configuration;
no child rules are evaluated when an invalid algorithm is present.

**Required rule effects:** Every rule must explicitly declare
`"effect": "permit"` or `"effect": "deny"`; there is **no default effect**.
An absent, null, empty, non-string, or unknown effect makes the entire policy
return `deny` with `reason="invalid_effect"` and no obligations. The engine
checks all rules before matching actions or resources, including rules that
would not be reached because of an earlier permit. In a PolicySet it checks
all nested children before combining decisions; this holds for all three
combining algorithms and both compiled and interpreted evaluation.

`rbacx lint` reports `INVALID_EFFECT` for affected rules, and the JSON Schema
validator already requires `effect`. **Compatibility:** rules that omitted
`effect` and previously received an implicit permit must be updated to specify
an intentional `"permit"` or `"deny"`. Rule effects are case-insensitive at
runtime for compatibility, but schema validation requires lowercase values.

**Resource constraints fail closed:** A rule's `resource` may be
omitted (legacy wildcard), or it must be a mapping. The optional `attrs`
field must be a mapping of required resource attributes; `attributes` is a
supported legacy alias, but the two spellings cannot appear together in one
resource selector. Values such as `null`, `false`, `[]`, numbers or strings
are **not** interpreted as unconstrained wildcard attributes. Any malformed
resource selector anywhere in a policy (including a nested PolicySet) causes
`deny` with `reason="invalid_resource"` before the engine evaluates rules,
regardless of their action or the combining strategy. The compiler and
interpreter enforce the same rule, and `rbacx lint` reports
`INVALID_RESOURCE`. An explicit empty mapping (`"attrs": {}`) is valid and
unconstrained. When matching required attributes, a malformed input
`resource.attrs` cannot fall back to `resource.attributes`.

**Compatibility:** correct malformed attribute selectors and use a single
spelling per rule. If you previously relied on the accidental wildcard
behavior of `"attrs": null` or `"attrs": []`, replace those values with
`"attrs": {}` **only when a wildcard is genuinely intended**. For tenant
checks, explicitly specify the required tenant attributes instead.

* **Role shorthand** – `"roles": ["admin", "editor"]` is sugar for a `hasAny` check on `subject.roles`; see below.

**Default `Guard` behavior:** unlike direct calls to the lower-level
`decide()` functions, `Guard` validates candidate policies before activation.
Malformed effects, algorithms, resources and conditions normally raise
`PolicyValidationError` at construction or replacement. The `invalid_*`
reasons described above refer to the raw evaluators (or Guards created with
`validate_policy=False`), **not** to successful activation of an invalid
policy. See [policy loading](policy_loading.md) and the
[2.0 migration guide](migration_1_to_2.md).

## Recommendations

* Start with **deny-by-default** (`deny-overrides`) and add explicit permits.
* Prefer **simple conditions**; avoid hidden coercions – types must match.
* Keep **resources typed** (e.g., `doc`, `invoice`) and avoid broad `*` unless required.
* Name every rule with unique **id** and tag high-risk rules with `obligations` (e.g., `mfa`).
* Validate policies with JSON Schema before loading and lint them in CI.
* Document ownership and review cadence for policy files.
* If strict mode is enabled, avoid relying on implicit coercions in `resource.id`, `resource.type`, `resource.attrs`, and pass aware `datetime` to time conditions. See [Types](types.md).
* For ReBAC, **model relationships narrowly** (least privilege), prefer **direct relations** over deep traversals, and document how relationship data is produced and expired.

## Policy structure (JSON/YAML)

Common top-level keys:

* `algorithm` — combining algorithm (optional; default `deny-overrides`).
* `rules` — list of rule objects.
* `policies` — list of child policies; each child can contain `rules` or
  another `policies` list. Children may have an optional string `id` for
  decision metadata (`policy_id`).
* Each rule must include `id`, `effect` (`permit`/`deny`), and `actions`.
  Optional fields include `resource`, `roles`, `condition`, and `obligations`.
  A resource selector may specify `type`, `id`, and `attrs` (or its legacy
  alias `attributes`).

### Schema and runtime compatibility

The bundled JSON Schema accepts named child policies and recursively nested
PolicySets, as supported by the runtime. `resource` and `resource.type` are
optional: omitting `resource` or using `"resource": {}` is a **wildcard**
selector, matching every resource for the rule's actions. This is retained
for backwards compatibility, **not** recommended for new security policies.
Prefer explicit selectors such as `"resource": {"type": "document"}`.

Resource `attrs` and the legacy alias `attributes` must be mappings and
**cannot appear together** in the same selector. Validation rejects malformed
values, but it does not prove that the *intended permissions* are safe: lint
and review broad rules before deploying. Required `effect` and valid `actions`
are still enforced by the schema. `rbacx validate` uses this same schema.

## Conditions

Built-in operators include:

* **Comparisons**: `==`, `!=`, `<`, `<=`, `>`, `>=`
* **Collections**: `hasAny`, `hasAll`, `in`, `contains`
* **Time**: `before`, `after`, `between`

**Safe attribute equality:** in `==` and `!=`, missing or `null` operands are invalid in **both** modes. They cause `condition_type_mismatch`, so that rule does not match, even under `not`. A policy comparing `subject.attrs.tenant_id` with `resource.attrs.tenant_id` will deny when either value is missing or `null`. By default in RBACX 2.0 (`strict_types=True`), these operators additionally require matching Python types (`True` never equals `1`, and `1` never equals `1.0`). See [Types](types.md) for migration notes.

### Unknown condition operators

Condition objects must contain **exactly one supported DSL operator**. Unknown
operators, empty condition objects, and objects with multiple operators are
invalid; `and`/`or` require a list or tuple of child conditions. The engine
returns `deny` with `reason="invalid_condition"`, including in compiled mode
and nested PolicySets. Invalid operators are rejected **before** short-circuit
rules or actions can grant access. In particular, `not` cannot turn an unknown
operator into `True`.

```json
{"condition": {"not": {"equals": [1, 2]}}}
```

This policy condition is invalid: use the supported `==` operator rather than
`equals`. `rbacx lint` reports `INVALID_CONDITION`. Direct callers of
`eval_condition()` receive `ConditionTypeError("unknown_condition_operator")`.
Previously unknown operators could silently evaluate to `False`; code relying
on this behaviour must correct the operator names. Literal Boolean conditions
retain their legacy semantics.

### Relationship conditions (ReBAC)

Use `rel` to require that a subject has a specific **relation** to the resource. The engine consults the configured `RelationshipChecker`.

**Short form** (uses the request’s subject/resource):

```json
{ "rel": "owner" }
```

**Extended form** (JSON with explanatory comments):

```jsonc
{
  "rel": {
    "relation": "editor",
    "subject": { "type": "user", "id": "u123" },   // optional override
    "resource": { "type": "doc", "id": "d42" },    // optional override
    "ctx": { "reason": "delegation" }              // optional per-check context
  }
}
```

Semantics:

* If `subject`/`resource` are omitted, the engine uses the inputs of the access check.
* `ctx` (if provided) is merged into a dedicated ReBAC context for the checker.
* **Fail-closed**: if no `RelationshipChecker` is configured, `rel` evaluates to `false`.
* Combine with ABAC/RBAC conditions as usual (e.g., require a role **and** a relationship).

> Tip: In tuple/graph systems (e.g., SpiceDB, OpenFGA), relationships are expressed as *subject–relation–object* and can be modeled for users, groups, and object hierarchies.

## Role shorthand

Instead of writing a `hasAny` condition for the common case of checking
`subject.roles`, use the `roles` shorthand directly on the rule:

```json
{
  "id": "doc-read",
  "effect": "permit",
  "actions": ["read"],
  "resource": { "type": "doc" },
  "roles": ["admin", "editor"]
}
```

This is exactly equivalent to:

```json
{
  "id": "doc-read",
  "effect": "permit",
  "actions": ["read"],
  "resource": { "type": "doc" },
  "condition": { "hasAny": [{ "attr": "subject.roles" }, ["admin", "editor"]] }
}
```

### Combining `roles` with `condition`

When both `roles` and `condition` are present the engine combines them with
**AND** — both must be satisfied for the rule to match:

```json
{
  "id": "doc-read-sensitive",
  "effect": "permit",
  "actions": ["read"],
  "resource": { "type": "doc" },
  "roles": ["admin"],
  "condition": { "==": [{ "attr": "resource.attrs.sensitivity" }, "high"] }
}
```

### Conflict: both `roles` and `condition` constrain `subject.roles`

If `condition` also references `subject.roles` the engine still combines with
AND — the result is the **intersection** and may be narrower than intended:

```json
{
  "roles": ["admin"],
  "condition": { "hasAny": [{ "attr": "subject.roles" }, ["admin", "user"]] }
}
```

Effective check: `subject.roles ∩ [admin]` AND `subject.roles ∩ [admin, user]`
→ only `admin` passes (the wider condition is shadowed by the narrower `roles`).

> **Recommendation:** avoid redundant role constraints. Run `rbacx lint` before
> deploying — the linter emits `ROLES_CONDITION_OVERLAP` when it detects this
> pattern and explains the AND semantics in the warning message.

## Examples

### Permit with MFA requirement

```json
{
  "rules": [
    {
      "id": "doc_read",
      "effect": "permit",
      "actions": ["read"],
      "resource": { "type": "doc" },
      "obligations": [ { "type": "require_mfa" } ]
    }
  ]
}
```

### ReBAC: owner may edit their document

```json
{
  "rules": [
    {
      "id": "doc_edit_owner",
      "effect": "permit",
      "actions": ["edit"],
      "resource": { "type": "doc" },
      "condition": { "rel": "owner" }
    }
  ]
}
```

### Combine ABAC and ReBAC: editors in same tenant, during a time window

```yaml
algorithm: deny-overrides
rules:
  - id: doc_edit_editor_tenant_hours
    effect: permit
    actions: [edit]
    resource: { type: doc, attrs: { tenant_id: "${context.tenant_id}" } }
    condition:
      and:
        - rel: editor
        - between:
            - attr: context.now
            - ["2025-01-01T09:00:00Z", "2025-12-31T18:00:00Z"]
```

### First-applicable

Stops on the first matched permit/deny, useful for ordered policies.

#### YAML example

```yaml
algorithm: first-applicable
rules:
  - id: p1
    effect: permit
    actions: [read]
    resource: { type: doc }
    roles: [user, viewer]          # shorthand for hasAny on subject.roles
    # equivalent (legacy syntax):
    # condition:
    #   hasAny:
    #     - attr: subject.roles
    #     - [user, viewer]
  - id: d1
    effect: deny
    actions: [delete]
    resource: { type: doc }
```

## Testing & validation tips

* Write **table-driven tests** per rule (inputs → expected decision).
* Include **negative tests** for missing relations (ReBAC) and type mismatches (ABAC).
* In CI, run the **linter** and **schema validation** before deploying policies.
* For ReBAC backends, seed **fixture tuples/relationships** for deterministic tests.

> **Depth limit:** condition trees are evaluated up to `MAX_CONDITION_DEPTH`
> levels of `and`/`or`/`not` nesting (default: 50).  Real policies are
> well within this limit; it exists solely as a DoS guard for policies
> loaded from external sources.
