
# Obligations & Challenges

This page documents the built-in obligation types enforced by `BasicObligationChecker` and shows how to extend the checker with custom policies (e.g., geo-fencing). It also clarifies how to target obligations to a specific decision effect (`permit` vs `deny`) and how `challenge` hints are surfaced to the PEP layer.

## Obligations and deny decisions

When `Guard` produces a `deny` decision, `Decision.obligations` is always
`[]` — neither obligations attached to a matched deny rule nor outstanding
obligations from a failed `permit` are passed to the caller. A custom PEP must
never execute obligations after access is denied.

This is a deliberate security decision aligned with XACML recommendations:

* **Obligations are side effects** (log access, mask data, add watermark,
  trigger a webhook). Executing them on a denied request can cause unexpected
  behaviour, information leakage, or policy bypass.
* **`deny` is a terminal state** — under `deny-overrides` the loop breaks on
  the first matching deny, so evaluation may be incomplete and the context
  not fully resolved.
* **Predictability** — the engine guarantees `obligations` is always a `list`
  and is non-empty only on `permit`.

If you need the PEP to know *why* a request was denied, use `Decision.reason`
and `Decision.rule_id`. Authentication challenges (e.g. `WWW-Authenticate`
headers) use the separate `Decision.challenge` field. The Guard sets it either
when a `permit` fails an authentication obligation or when a **matched explicit
deny rule** declares the safe, metadata-only `http_challenge` with `on: deny`.
Neither path grants access.

## Compatibility

The checker accepts both legacy and modern raw decision shapes:

* **Legacy:** `{"decision": "permit" | "deny", "obligations": [...]}`
* **Modern:** `{"effect": "permit" | "deny", "allowed": bool, "obligations": [...]}`

Rules of thumb:

* Any **non-`permit`** decision fails closed: `ok=False`.
* When effect is **`permit`**, obligations targeted at `permit` are evaluated; if any fails, `(ok=False, challenge=...)`.
* `BasicObligationChecker.check()` supports `on: "permit" | "deny"` for direct
  callers. **Guard does not invoke custom obligation checkers for explicit deny
  decisions**; instead, it extracts only `http_challenge` metadata from the
  winning deny rule (see below). Other deny-side obligations are not executed.

### Errors in custom checkers

`Guard` invokes the configured `obligation_checker.check(...)` for a policy
`permit` before granting access. **If that call raises an exception**, including
from an asynchronous checker, the engine logs the failure and returns a
`Decision` with `allowed=False`, `effect="deny"`, and
`reason="obligation_failed"`. The rule metadata is retained for diagnostics,
but executable obligation handlers are **not** invoked and access is not granted.
A pre-existing policy `deny` is not passed to the checker.

An error is **not** treated like a successful check and is not cached as a
final authorization result; the checker is called again on the next evaluation,
even if the underlying policy evaluation came from the decision cache. Ensure
your PEP uses `Decision.allowed` and does not treat the presence of a matched
`permit` rule as sufficient for access.

## Obligations targeting `deny`

An **explicitly matched deny rule** may contain `{"on": "deny", "type":
"http_challenge", "attrs": {"scheme": "Basic"}}`. The evaluator extracts this
**pure metadata** as `Decision.challenge="http_basic"`; it does not call
`BasicObligationChecker`, custom checkers, or registered obligation handlers.
`Decision.allowed` stays `False`, and `Decision.obligations` stays `[]`.
On a successful `permit`, the Guard exposes and executes only obligations
whose target is `permit` (or omitted, which defaults to `permit`); a deny-side
`http_challenge` attached to a permit rule does nothing.

Only `http_challenge` with explicit `on: deny` is supported on this path;
other obligation types have no effect. Schemes `Basic`, `Bearer`, and `Digest`
map to `http_basic`, `http_bearer`, and `http_digest`. Unknown or missing
schemes map to `http_auth`. Optional `condition` is evaluated against the
request environment; a false or invalid condition produces **no challenge**,
without altering the deny decision. When combining policies, **only the
selected deny rule/policy** may provide a challenge; an overridden deny cannot
leak a challenge into an allowed decision. Default-deny (`no_match`) and
invalid policies do not emit policy-authored challenges.

The PEP decides whether an HTTP 401 with `WWW-Authenticate` is appropriate;
a policy `deny` is not automatically an authentication failure. Avoid exposing
internal `Decision.reason` or `rule_id` in a public response.

## Built-in obligation types

> Unless noted, these apply when `on: "permit"`.

* `require_mfa` → `challenge="mfa"` when `context.attrs["mfa"]` is falsy.
* `require_level` (`attrs.min`) → `challenge="step_up"` if the authentication
  level is below the required minimum **or if either value is missing/invalid**.
* `http_challenge` (`on: permit|deny`, `attrs.scheme` = `Basic|Bearer|Digest`) →
  `challenge="http_basic" | "http_bearer" | "http_digest"`; unknown/omitted scheme → `http_auth`.
* `require_consent` (optional `attrs.key`) → `challenge="consent"` when consent is missing.

  * With a key: expect `context.attrs["consent"][key] is True`.
  * Without a key: expect any truthy `context.attrs["consent"]`.
* `require_terms_accept` → `challenge="tos"` when `context.attrs["tos_accepted"]` is falsy.
* `require_captcha` → `challenge="captcha"` when `context.attrs["captcha_passed"]` is falsy.
* `require_reauth` (`attrs.max_age`) → `challenge="reauth"` if the last
  authentication is too old **or if either value is missing/invalid**.
* `require_age_verified` → `challenge="age_verification"` when `context.attrs["age_verified"]` is falsy.

## Policy examples

### YAML — MFA on `permit`

```yaml
# A permit rule that requires MFA before access is actually granted.
obligations:
  - on: permit
    type: require_mfa
```

### JSON — HTTP challenge on an explicit `deny`

```json
{
  "rules": [
    {
      "id": "deny-unauthenticated-read",
      "effect": "deny",
      "actions": ["read"],
      "resource": { "type": "document" },
      "condition": { "==": [{ "attr": "context.authenticated" }, false] },
      "obligations": [
        {
          "on": "deny",
          "type": "http_challenge",
          "attrs": { "scheme": "Bearer" }
        }
      ]
    }
  ]
}
```

For a matching deny, `Decision.challenge` is `"http_bearer"` and
`Decision.obligations` is `[]`. For nonmatching rules the default deny has no
challenge. No deny-side handler runs.

### YAML — Geo-fencing (custom extension example)

```yaml
# Example obligation we will implement via a custom checker:
# Allow only if user's geo is in the allowed set.
obligations:
  - on: permit
    type: require_geo
    attrs:
      allow: ["EU", "US"]
```

> Expected context for geo: `context.attrs["geo"]` should contain a short region code (e.g., `"EU"`, `"US"`, `"APAC"`).

## Extending the checker (custom obligations)

To add your own obligation types (e.g., `require_geo`), subclass `BasicObligationChecker` and handle your `type`. Always call `super().check(...)` first to preserve built-ins and fail-closed semantics.

```python
# src/myapp/obligations.py
from rbacx.core.obligations import BasicObligationChecker

class CustomObligationChecker(BasicObligationChecker):
    def check(self, decision, context):
        # Let the base checker evaluate built-ins first.
        ok, ch = super().check(decision, context)
        if not ok:
            return ok, ch

        # Determine current effect in the same manner as the base checker does:
        effect = decision.get("effect")
        if effect is None:
            effect = "permit" if decision.get("decision") == "permit" else "deny"
        if effect not in ("permit", "deny"):
            effect = "deny"  # fail-closed

        ctx = getattr(context, "attrs", context) or {}
        obligations = decision.get("obligations") or []

        for ob in obligations:
            if (ob or {}).get("on", "permit") != effect:
                continue
            if (ob or {}).get("type") == "require_geo":
                allow_list = set(((ob.get("attrs") or {}).get("allow") or []))
                if not allow_list:
                    # No allow-list means fail-closed
                    return False, "geo"
                if ctx.get("geo") not in allow_list:
                    return False, "geo"

        return True, None
```

Then wire your checker into the Guard (where you construct your PDP/PEP integration). The Guard should consume `(ok, challenge)` and, on failure, flip `permit → deny`, adding the `challenge` to the final `Decision`.


## Conditional obligations

An obligation may carry an optional ``condition`` field evaluated against the
full request env before the obligation is enforced.  When the condition is
``False`` the obligation is silently skipped; when the field is absent the
behaviour is unchanged.

```json
{
  "type": "require_mfa",
  "on": "permit",
  "condition": {"==": [{"attr": "resource.attrs.sensitivity"}, "high"]}
}
```

The condition supports the full DSL — comparisons, collections, time operators,
logical operators, and ``attr`` references to ``subject``, ``resource``,
``action``, and ``context``.

### Examples

**MFA only for high-sensitivity resources:**

```json
{
  "obligations": [
    {
      "type": "require_mfa",
      "on": "permit",
      "condition": {"==": [{"attr": "resource.attrs.sensitivity"}, "high"]}
    }
  ]
}
```

**Step-up auth only for premium users:**

```json
{
  "obligations": [
    {
      "type": "require_level",
      "on": "permit",
      "attrs": {"min": 2},
      "condition": {"==": [{"attr": "subject.attrs.tier"}, "premium"]}
    }
  ]
}
```

**Mixed — conditional and unconditional obligations together:**

```json
{
  "obligations": [
    {
      "type": "require_mfa",
      "on": "permit",
      "condition": {"==": [{"attr": "resource.attrs.sensitivity"}, "high"]}
    },
    {
      "type": "require_terms_accept",
      "on": "permit"
    }
  ]
}
```

MFA is required only when the resource is high-sensitivity; ToS acceptance
is always required on permit.

### Error handling

When a conditional obligation applies to a `permit` decision, a condition that
returns `False` skips that obligation. A condition that raises
`ConditionTypeError` or `ConditionDepthError` instead **denies** the permit
(`reason="obligation_failed"` in `Guard`). A broken condition must never turn
a required authorization check into a no-op. This also applies to executable
obligation handlers, including when a custom checker permits the raw decision.

---
## Context contract (quick reference)

The checker reads the following `context.attrs[...]` keys when relevant:

* `mfa: bool`
* `auth_level: int`
* `consent: bool | {str: bool}`
* `tos_accepted: bool`
* `captcha_passed: bool`
* `reauth_age_seconds: int`
* `age_verified: bool`
* `geo: str` (custom example)


## Conditional obligations

An obligation can carry an optional `condition` field.  The obligation is
enforced **only when the condition evaluates to `True`** against the full
evaluation environment (`subject`, `resource`, `action`, `context`).
All operators available in rule conditions are supported.

### Example — MFA only for sensitive resources

```json
{
  "rules": [
    {
      "id": "doc-read",
      "effect": "permit",
      "actions": ["read"],
      "resource": {"type": "doc"},
      "obligations": [
        {
          "type": "require_mfa",
          "on": "permit",
          "condition": {"==": [{"attr": "resource.attrs.sensitivity"}, "high"]}
        }
      ]
    }
  ]
}
```

With this policy, MFA is required only when `resource.attrs.sensitivity == "high"`.
Requests for low-sensitivity documents are permitted without MFA.

### Example — step-up auth for premium users

```json
{
  "type": "require_level",
  "on": "permit",
  "attrs": {"min": 2},
  "condition": {"==": [{"attr": "subject.attrs.tier"}, "premium"]}
}
```

### Condition namespace

Inside an obligation condition, the same attribute paths available in rule
conditions are accessible:

| Path | Description |
|---|---|
| `subject.id` | Subject identifier |
| `subject.roles` | Subject role list |
| `subject.attrs.*` | Subject attributes |
| `resource.type` | Resource type |
| `resource.id` | Resource identifier |
| `resource.attrs.*` | Resource attributes |
| `context.*` | Context attributes |

### Fail-closed behaviour

A condition that evaluates to `False` skips its obligation. A condition that
raises `ConditionTypeError` or `ConditionDepthError` denies the permit instead
of silently dropping the obligation. This prevents a malformed policy from
bypassing MFA, consent, reauthentication, or a registered obligation handler.
Obligations without a `condition` field behave as before.

## Executable obligation handlers

Instead of inspecting `Decision.obligations` and dispatching handlers manually,
register them directly on the `Guard` instance:

```python
from rbacx.core.engine import ObligationNotMetError

def check_mfa(decision, context):
    if not context.attrs.get("mfa"):
        raise ObligationNotMetError("MFA not satisfied", challenge="mfa")

async def check_geo(decision, context):
    if context.attrs.get("geo") not in ("EU", "US"):
        raise ObligationNotMetError("Geo not allowed", challenge="geo")

guard.register_obligation_handler("require_mfa", check_mfa)
guard.register_obligation_handler("require_geo", check_geo)
```

Handler signature: `(decision: Decision, context: Context) -> None` (sync or async).

**Behaviour:**

* Handlers are called **only for `permit` decisions**, in the order obligations
  appear in the matched rule.
* Raising :class:`~rbacx.core.engine.ObligationNotMetError` flips the
  decision to `deny` with `reason="obligation_failed"`.  Set `challenge=` to
  propagate a machine-readable hint (e.g. `"mfa"`) to `Decision.challenge`.
* Any other exception is logged and also flips to `deny` (fail-closed).
* When the first handler raises, subsequent handlers are **skipped** (fail-fast).
* Registering a handler for a type that already has one **replaces** the
  previous handler.
* Conditional obligations (`condition` field) are respected — a `False`
  condition skips the handler; an invalid condition denies access without
  invoking the handler.
* Unregistered obligation types are left in `Decision.obligations` for manual
  handling — backward-compatible with the existing approach.

**`ObligationNotMetError`** is importable from `rbacx.core.engine`.

---

## Notes & best practices

* Keep obligation handlers **pure** (no I/O) and quick; they run in the request path.
* Use `on: "deny"` to add *diagnostics/UX* to denials (e.g., prompt client re-auth).
* For `require_level` and `require_reauth`, **do not** omit `attrs.min` or
  `attrs.max_age`. Both thresholds and the corresponding context values
  (`auth_level`, `reauth_age_seconds`) must be non-negative integers (decimal
  integer strings are accepted for backward compatibility). Missing values,
  booleans, fractions, negatives, and malformed strings fail closed with
  `step_up` or `reauth`, respectively. Missing context is *not* interpreted as
  a freshly authenticated user.
* Unknown `type` values should be treated as **advice** and ignored by the checker unless you explicitly implement them.

## Masking and redaction paths

The `apply_obligations(...)` helper supports `mask_fields` and `redact_fields`
with dotted paths and optional list indices such as `items[0].token`.
Negative indices are ignored rather than overwriting the last item. A single
path can expand an existing list by at most 1024 entries to avoid accidental
large allocations (e.g. `items[2000000]`). Existing entries beyond that
index may be masked normally.

For compatibility, the helper's default ``strict=False`` treats malformed
paths as no-ops and ignores unknown obligation types. Opt in to
``apply_obligations(..., strict=True)`` to raise `ValueError` for malformed
specifications, invalid paths or incompatible path containers. The
`DecisionLogger` uses strict mode by default when redactions are configured:
if redaction cannot be completed, it logs an error marker instead of the
potentially sensitive `env` (see [Logging](logging.md)).
