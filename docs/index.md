# RBACX

**RBAC + ABAC + ReBAC authorization for Python** with a clean architecture, declarative JSON policies, framework adapters, and optional hot reloading.

**2.0.0 is being prepared and is not published yet.** See the
[major-version migration guide](migration_1_to_2.md) for security behavior changes.

---

## Inspiration & Philosophy

RBACX is inspired by:
- **OWASP-aligned practices** like *deny by default* and *least privilege*.
- The recurring **pain for Python developers** switching between projects with inconsistent authorization stacks.
- The **XACML** model (policies, rules, effects, combining algorithms, obligations), **simplified** and made friendlier for web developers using JSON and a Python-first API.

> Our philosophy: **security should be understandable and ergonomic for developers** so that correct authorization becomes the *path of least resistance*.

---

## What you get

- **RBAC + ABAC + ReBAC** in a single engine (role checks, attribute conditions, and relationship checks).
- **Declarative policies** (JSON/YAML or Python dict) with compact operators, including time operators and `rel` condition for relationship checks.
- **Secure defaults**: `deny-overrides` by default; also `permit-overrides`, `first-applicable`.
- **Role hierarchy** via resolvers (`StaticRoleResolver` and custom implementations).
- **Explainable decisions** (`allowed`, `effect`, `reason`, `rule_id`) and **obligations** (e.g., require MFA).  Pass `explain=True` to get `Decision.trace: list[RuleTrace]` — a per-rule log showing which rules matched and why others were skipped.
- **Batch evaluation** (`evaluate_batch_async` / `evaluate_batch_sync`): evaluate multiple requests concurrently in a single call, results in input order — ideal for populating UIs that need to know which actions are available for a user.
- **ReBAC providers**: optional integrations for **OpenFGA** and **SpiceDB/Authzed**.
- **Hot reload** from file/HTTP/S3 using ETag checks.
- **Adapters** for FastAPI/Starlette, Flask, Django/DRF, Litestar.
- **Observability**: logging hooks and metrics sinks (Prometheus/OpenTelemetry).
- **Optional decision caching**: pluggable cache (`AbstractCache`) per `Guard`, disabled by default. Supply a cache implementation (e.g. `DefaultInMemoryCache` or `RedisCache`) through `cache=` and choose a `cache_ttl` if needed; clear with `guard.clear_cache()`.
- **CLI & linting**: `rbacx validate` to schema‑check, `rbacx lint` to lint, `rbacx check` to validate then lint.
- **AI Policy Authoring** (`rbacx[ai]`): generate policies from OpenAPI schemas, refine iteratively with natural-language feedback, and explain decisions in plain English.
- **Test coverage**: CI requires 100% of configured statement and branch coverage with a tracked register of legacy exclusions (see [CI and coverage](ci.md)).

---

## Quick start

### 1) Install
```bash
pip install rbacx
```

### 2) Define a minimal policy (JSON)
```json
{
  "algorithm": "deny-overrides",
  "rules": [
    {
      "id": "allow_read_public",
      "effect": "permit",
      "actions": ["read"],
      "resource": { "type": "doc" },
      "condition": { "==": [ { "attr": "resource.attrs.visibility" }, "public" ] },
      "obligations": [ { "type": "require_mfa", "on": "permit" } ]
    }
  ]
}
```

### 3) Evaluate in Python

The public evaluator accepts `Subject`, `Action`, `Resource`, and optional
`Context` objects; request dictionaries or bare action strings are not its API.

```python
from rbacx import Action, Context, Guard, Resource, Subject

policy = {
    "algorithm": "deny-overrides",
    "rules": [{
        "id": "allow_read_public",
        "effect": "permit",
        "actions": ["read"],
        "resource": {"type": "doc"},
        "condition": {"==": [{"attr": "resource.attrs.visibility"}, "public"]},
        "obligations": [{"type": "require_mfa", "on": "permit"}],
    }],
}

result = Guard(policy).evaluate_sync(
    subject=Subject(id="u1", roles=["reader"]),
    action=Action("read"),
    resource=Resource(type="doc", id="d1", attrs={"visibility": "public"}),
    context=Context(attrs={"mfa": True}),
)
assert result.allowed is True
print(result.effect, result.reason, result.rule_id)
```

### 4) (Optional) Use a web adapter

**FastAPI**
```python
from fastapi import FastAPI, Request
from rbacx import Action, Context, Guard, Resource, Subject
from rbacx.adapters.fastapi import require_access

app = FastAPI()

policy = {"rules": [{"id": "docs_read", "effect": "permit", "actions": ["read"],
                     "resource": {"type": "doc"}}]}
guard = Guard(policy)

def build_env(request: Request):
    user = request.headers.get("x-user", "anonymous")
    return Subject(id=user, roles=["user"]), Action("read"), Resource(type="doc"), Context()


@app.get("/docs")
@require_access(guard, build_env)
def docs():
    return {"ok": True}
```

---

## Documentation map

**Start here**
- [Upgrade 1.x → 2.0.0](migration_1_to_2.md)
- [Quickstart](quickstart.md)
- [Why choose RBACX](why_choose.md)
- [Highlights](highlights.md)
- [Strategies](strategies.md)

**Core concepts**
- [Architecture](architecture.md)
- [Security model](security.md)
- [Explainability (reasons & obligations)](reasons.md)
- [Role hierarchy](roles.md)
- [Audit mode](audit_mode.md)
- [Obligations](obligations.md)
- [Decision caching](caching.md)
- [Types](types.md)

**Policy**
- [Policy authoring](policy_authoring.md)
- [Policy catalog](policy_catalog.md)
- [Time operators](time_operators.md)
- [Policy loading (hot reload)](policy_loading.md)
- [Policy stores](policy_stores.md)
- [Custom Policy Source](custom_policy_source.md)
- [HTTP mapping](http_mapping.md)

**ReBAC**
- [Overview](rebac/index.md)
- [Local Provider](rebac/local.md)
- [OpenFGA Provider](rebac/openfga.md)
- [SpiceDB / Authzed Provider](rebac/spicedb.md)

**Integration**
- [Web adapters](web_adapters.md)
- [Custom adapters](adapters.md)
- [Try examples](try_examples.md)

**Observability**
- [Metrics](metrics.md)
- [OpenTelemetry](otel_metrics.md)
- [Prometheus](prometheus.md)
- [Logging](logging.md)
- [Policy diagnostics](diagnostics.md)
- [Observability stack](observability_stack.md)

**Performance & operations**
- [Performance guide](performance.md)
- [Benchmarks](benchmarks.md)
- [CI](ci.md)
- [Migration (RBAC→ABAC)](migration_rbac_to_abac.md)

**AI**
- [AI Policy Authoring](ai_policy_authoring.md)

**Reference**
- [Public API](api.md)
