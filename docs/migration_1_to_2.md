# Upgrading from RBACX 1.x to 2.0.0

> **Status:** release preparation. Version 2.0.0 is not published yet.
> The primary change is deliberately stricter authorization: a malformed
> policy or failed security check must not accidentally grant access.

This is a **major security release**, not a drop-in behavioral equivalent of
1.18.0. Public root imports (`Guard`, `Subject`, `Action`, `Resource`, `Context`,
`Decision`, `HotReloader`, `load_policy`) remain available. Applications still
need to test their policies, adapters, error handling and rollout procedures.

## Critical defaults changed in 2.0.0

**These are breaking changes. Test them before upgrading production applications.**

| Setting | 1.x default | 2.0.0 default | Possible impact | Explicit legacy behavior |
| --- | --- | --- | --- | --- |
| `Guard(strict_types=...)` | `False` | **`True`** | ABAC rules that relied on `True == 1`, `1 == 1.0`, stringified resource attributes, or string/epoch request dates may now deny | `Guard(policy, strict_types=False)` |
| `HTTPPolicySource(block_private_ips=...)` | `False` | **`True`** | Intranet, localhost, RFC1918, link-local, and internal DNS policy endpoints will be blocked; connection failures can make reloads stale | `HTTPPolicySource(url, block_private_ips=False)` **only for trusted private destinations** |

**Strict types:** normalize the data in `Subject`, `Resource`, and `Context` and
use timezone-aware `datetime` objects for request time attributes. Timezone-
qualified ISO literals in JSON *policies* remain supported. An explicit
`strict_types=False` only restores the legacy comparison mode; it does not
undo unrelated security fixes in 2.0.0.

**HTTP SSRF protection:** protected mode validates *every* resolved address
at connection time, pins the checked destination, disallows ambient proxies,
restricts redirects to the same origin, and rejects private/non-global IPs.
For a **trusted** internal endpoint, opt out explicitly:

```python
from rbacx.store import HTTPPolicySource

internal_source = HTTPPolicySource(
    "https://policy-service.internal.example/rbac.json",
    block_private_ips=False,  # trusted intranet only; restores legacy transport
)
```

This opt-out disables the protected socket path; enforce trusted origin
configuration, TLS, and egress controls separately. No `block_private_ips`
setting protects against an attacker who controls your deployed policy itself.

## Upgrade checklist

1. **Validate every policy** with `rbacx validate` and `rbacx lint`. Do not test
   only policies used by happy-path requests; check every nested PolicySet and
   source revision. Fix invalid effects, algorithms, resource selectors and DSL
   operators. An empty `{}` remains a supported deny-all bootstrap policy.
2. **Review `Guard` type semantics.** `Guard(policy)` now defaults to
   `strict_types=True` (1.x defaulted to `False`). Test old permits that depend
   on missing/null attributes, Boolean-vs-number comparisons, stringified
   resource IDs/attributes, ISO-string or epoch **request** time attributes,
   caveated ReBAC inheritance and obligation failures. A previously permitted request may
   now deny. `Guard(policy, strict_types=False)` preserves the legacy type
   mode explicitly, but **does not** undo the other 2.0 security fixes.
3. **Review policy loading.** An invalid Guard startup policy raises
   `PolicyValidationError`. A rejected replacement sets `policy_state="INVALID"`
   and blocks permits by default. Choose an explicit recovery policy, and
   distinguish malformed sources (`INVALID`) from availability failures (`STALE`).
4. **Update integrations.** Replace in-place policy mutations with
   `guard.set_policy(new_policy)`. For injection-only ASGI middleware specify
   `mode="inject"`; `mode="enforce"` requires a callable `build_env`.
5. **Update deny handling.** Do not execute or inspect
   `Decision.obligations` on denied decisions; the list is always empty.
   Authentication hints on explicit deny are in `Decision.challenge`.
6. **Review cache/revocation consistency.** ReBAC cross-request decision caching
   requires a truly shared, authoritative ACL revision. Without a revision
   callback it remains disabled; missing or changing revisions deny access.
7. **Choose source protections deliberately.** HTTP `block_private_ips=True`
   is now the default; private/intranet sources need an explicit, reviewed
   `block_private_ips=False`. Remote-policy `max_staleness=None` remains
   the default; configure a maximum age based on revocation requirements.
8. **Run integration tests** for all applications that consume RBACX, monitor
   deny rates/reload state, and plan rollback of the *application and its
   policy files together*. Do not use a stale policy file to paper over errors.

## Authorization behavior changes

| 1.x behavior to re-check | 2.0.0 behavior | Required action |
| --- | --- | --- |
| Missing or unrecognized `effect` could implicitly permit | Invalid rule effect denies; `Guard` rejects invalid activation | Add explicit `"effect": "permit"` or `"deny"` |
| Malformed PolicySet combining algorithm could choose a permissive fallback | Unsupported/empty algorithm denies | Use `deny-overrides`, `permit-overrides`, or `first-applicable` |
| Malformed `resource.attrs` could act as a wildcard | Invalid selector denies | Use a mapping and never provide `attrs` and `attributes` together |
| Unknown condition operator could be hidden by `not` or earlier matching rules | Invalid DSL tree denies | Fix operator names/shape; lint all nested rules |
| `Guard(policy)` used lax comparisons; `True == 1`, resource stringification and string/epoch date *attributes* could permit | **`Guard(policy)` is strict by default**; incompatible types and string/epoch request attributes do not match. Timezone-qualified ISO literals in JSON policies still work | Normalize request attributes to aware datetimes; opt out only deliberately with `strict_types=False` |
| Missing/null ABAC attributes could compare equal | Missing/null equality fails closed in **both** modes | Supply present, non-null attributes; the lax opt-out does not reinstate unsafe missing-value behavior |
| Failure in obligation checker/handler could leak a `permit` | Failed checker or conditional obligation denies | Handle `obligation_failed`, step-up and reauthentication challenges |
| Denied decision could contain obligation list | Deny has `obligations=[]`; safe challenge hints use `Decision.challenge` | Update PEP or HTTP mapping |
| Mutating a passed policy dictionary could modify a running Guard | Guard uses defensive snapshots | Publish changes with `guard.set_policy()` |
| ASGI middleware with missing environment builder could act as injection-only | Enforce mode rejects invalid configuration | Supply `build_env` or choose explicit `mode="inject"` |
| ReBAC inherited edge caveats could be skipped | Every traversed caveated edge must pass | Check caveat registry and data consistency |

## Policy validation and recovery

```python
from rbacx import Guard
from rbacx.core.engine import PolicyValidationError

# Empty bootstrap mapping deliberately denies all access.
guard = Guard({})

valid_policy = {
    "algorithm": "deny-overrides",
    "rules": [{
        "id": "document_read",
        "effect": "permit",
        "actions": ["read"],
        "resource": {"type": "document"},
    }],
}

guard.set_policy(valid_policy)

try:
    guard.set_policy({"rules": [{"id": "bad", "actions": ["read"]}]})
except PolicyValidationError:
    assert guard.policy_state == "INVALID"
    # The last valid policy is retained for diagnosis but default decisions deny.
```

`Guard(validate_policy=False)` is an explicit opt-out from candidate validation.
Use it only when another trusted component performs equivalent validation.
`Guard(on_invalid_policy="keep_last_valid")` opts into retaining the last
valid authorization behavior after an invalid update; this trades fail-closed
revocation safety for availability. Evaluate this decision with your threat
model rather than applying it as a blanket compatibility workaround.

`HotReloader(on_source_error="keep_last_valid")` is a **separate** option for
network or storage outages. `max_staleness` overrides indefinite fallback once
the upstream revision has not been successfully confirmed for too long.
Consult [policy loading](policy_loading.md) and [security](security.md).

## Deny obligations and challenges

```python
result = guard.evaluate_sync(subject, action, resource, context)
if not result.allowed:
    assert result.obligations == []
    # In a trusted PEP: inspect result.challenge for optional auth hints.
```

Do not assume that every deny is an authentication failure. If mapping to HTTP,
consider `401` only when your application has a genuine authentication flow.
See [obligations](obligations.md) and [HTTP mapping](http_mapping.md).

## HTTP policy-source SSRF and source freshness

```python
from rbacx.store import HTTPPolicySource

# Only for untrusted/publicly reachable policy URLs; private IPs will be blocked.
source = HTTPPolicySource(
    "https://policies.example.com/rbac.json",
    allowed_schemes=("https",),
    block_private_ips=True,
    allow_redirects=False,
)
```

The SSRF guard is **on by default in RBACX 2.0.0**. Existing intranet sources
will fail until explicitly configured with `block_private_ips=False`. Protected
mode checks DNS and pins the validated socket address, rejects non-global
addresses, disables ambient proxies, and limits redirects to the same origin.
Defense in depth still requires network egress controls and trusted source
configuration.

For remote-policy freshness:

```python
from rbacx import HotReloader

reloader = HotReloader(
    guard,
    source,
    initial_load=True,
    poll_interval=5,
    max_staleness=60,
    on_source_error="keep_last_valid",
)
reloader.check_and_reload()
```

The time limit starts with an initial grace period and is only renewed after a
successful source confirmation. Source errors cannot extend it. See
[reload monitoring](observability_stack.md).

## Decision caches and ReBAC

- Decision **cache keys** use HMAC-SHA256 with a fresh per-Guard secret to avoid
  exposing request attributes in Redis key names. Cached values are not
  encrypted. Existing raw-environment cache keys are not reused.
- ReBAC cached decisions require `Guard(acl_revision=...)` and an authoritative,
  strongly consistent, monotonically changing revision that covers **all** ACL
  changes in all application instances. Do **not** substitute a process-local
  counter. A revision read can still race with a later update after the check;
  use snapshot-consistent backend checks when strict linearizability is needed.
- Without `acl_revision`, `Guard` bypasses cross-request decision caching when
  a relationship checker is attached. This is the safe default.

See [caching](caching.md) and [ReBAC](rebac/index.md).

## AI-generated policies

OpenAPI `security` requirements are now interpreted more precisely, and the
prompt includes only allowlisted, bounded schema information. These changes
can produce different policy candidates for the same OpenAPI input.

For independent acceptance testing, pass application-defined `SecurityCase`
expectations to `AIPolicy.from_schema(..., security_cases=cases)`. The gate
uses `Guard` and rejects candidates whose decisions do not satisfy the cases;
failed refinements do not replace the previous accepted result. **Do not derive
trusted cases from the same LLM or untrusted schema.** External ReBAC stores
and application-specific handlers are not simulated by the gate. Human review
and production integration tests are still required.

See [AI policy authoring](ai_policy_authoring.md).

## What is not automatically migrated

There is no general-purpose migration tool for business intent: an invalid
policy cannot safely be rewritten to `permit` by a library. Review the intended
permissions explicitly. For a staged rollout, test 1.x and 2.0.0 decisions
against representative requests in an isolated environment, and inspect any
mismatches before switching production traffic.
