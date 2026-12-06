# RBACX


[![CI](https://github.com/Cheater121/rbacx/actions/workflows/ci.yml/badge.svg)](https://github.com/Cheater121/rbacx/actions/workflows/ci.yml)
[![Docs](https://img.shields.io/badge/docs-website-blue)](https://cheater121.github.io/rbacx/)
![Coverage](https://raw.githubusercontent.com/Cheater121/rbacx/badges/coverage.svg)


[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[![PyPI](https://img.shields.io/pypi/v/rbacx)](https://pypi.org/project/rbacx/)
[![Python](https://img.shields.io/pypi/pyversions/rbacx)](https://pypi.org/project/rbacx/)


Universal **RBAC/ABAC/ReBAC** policy engine for Python with a clean core, policy sets, a compact condition DSL (including time ops), and adapters for common web frameworks.

## Features
- Algorithms: `deny-overrides` (default), `permit-overrides`, `first-applicable`
- Conditions: `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `in`, `hasAll`, `hasAny`, `startsWith`, `endsWith`, `before`, `after`, `between`
- Role shorthand: `"roles": ["admin", "editor"]` on any rule — sugar for `hasAny` on `subject.roles`
- Explainability: `allowed`, `effect`, `reason`, `rule_id`, `obligations`, `challenge`
- Policy sets: combine multiple policies with the same algorithms
- Hot reload: file/HTTP/S3 sources with ETag and a polling manager
- Types & lint: mypy-friendly core, Ruff-ready
- AI Policy Authoring (`rbacx[ai]`): generate, refine, and explain policies using any OpenAI-compatible LLM

> **RBACX 2.0.0 migration — three breaking defaults:**
> `Guard(strict_types=True)`, `HTTPPolicySource(block_private_ips=True)`
> (SSRF protection) and `HotReloader(on_source_error="deny")` (detected policy
> source outages now deny access). `HotReloader(max_staleness=None)` is
> unchanged; a finite limit is recommended for production remote policies.
> Review the [1.x → 2.0 migration guide](docs/migration_1_to_2.md#critical-defaults-changed-in-200)
> before deploying, particularly with intranet policy stores or remote hot reload.

## Installation

**RBACX 2.0.0 — 2026-12-07.** Security behavior is stricter
than 1.x: `Guard(policy)` now defaults to `strict_types=True` (use an explicit
`strict_types=False` only for intentional legacy behavior). Read the
[migration guide](docs/migration_1_to_2.md) before upgrading.

```bash
pip install rbacx
```

Optional extras include adapters, metrics, YAML support, and AI policy authoring.

## Quickstart
```python
from rbacx import Action, Context, Guard, Subject, Resource

policy = {
    "algorithm": "deny-overrides",
    "rules": [
        {
            "id": "doc_read",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "doc", "attrs": {"visibility": ["public", "internal"]}},
            "roles": ["reader", "admin"],  # shorthand: hasAny on subject.roles
            # Or using the explicit condition syntax:
            # "condition": {"hasAny": [ {"attr": "subject.roles"}, ["reader", "admin"] ]},
            "obligations": [ {"type": "require_mfa"} ]
        },
        {"id": "doc_deny_archived", "effect": "deny", "actions": ["*"],
         "resource": {"type": "doc", "attrs": {"archived": True}}}
    ],
}

g = Guard(policy)

d = g.evaluate_sync(
    subject=Subject(id="u1", roles=["reader"]),
    action=Action("read"),
    resource=Resource(type="doc", id="42", attrs={"visibility": "public"}),
    context=Context(attrs={"mfa": True}),
)

assert d.allowed is True
assert d.effect == "permit"
print(d.reason, d.rule_id)  # "matched", "doc_read"
```

### Decision schema

`Guard.evaluate_sync()` and `Guard.evaluate_async()` return a `Decision` object:

- `allowed`: `bool` — whether the request is permitted.
- `effect`: `"permit"` or `"deny"` (there is no `.decision` field on this object).
- `reason`: diagnostic string such as `"matched"`, `"explicit_deny"`,
  `"no_match"`, `"invalid_policy"`, `"stale_policy"`, or `"obligation_failed"`.
- `rule_id` / `policy_id`: optional identifiers of the winning rule/policy.
- `obligations`: actions to perform only after a permit; **always empty on deny**.
- `challenge`: optional authentication/step-up hint, including on an explicit deny.
- `trace`: optional per-rule records with `explain=True`.

For the complete schema and reason values see [API](docs/api.md) and
[decision reasons](docs/reasons.md).

### Policy sets
Default algorithm is:
```python
from rbacx.core.policyset import decide as decide_policyset

policyset = {"algorithm": "deny-overrides", "policies": [policy, {"rules": []}]}
result = decide_policyset(policyset, {"subject": {"id": "u1", "roles": ["reader"]},
                                        "action": "read",
                                        "resource": {"type": "doc", "id": "42",
                                                     "attrs": {"visibility": "public"}}})
```
If you want to test, try this:
```python
from rbacx.core.policyset import decide as decide_policyset

# example set of policies
policyset = {
    "algorithm": "deny-overrides",
    "policies": [
        {"rules": [
            {"id": "allow_public_read", "effect": "permit", "actions": ["read"],
             "resource": {"type": "doc", "attrs": {"visibility": ["public"]}}}
        ]},
        {"rules": [
            {"id": "deny_archived", "effect": "deny", "actions": ["*"],
             "resource": {"type": "doc", "attrs": {"archived": True}}}
        ]},
    ],
}

# example request
req = {
    "subject": {"id": "u1", "roles": ["reader"]},
    "action": "read",
    "resource": {"type": "doc", "id": "42", "attrs": {"visibility": "public", "archived": False}},  # can try: would be `deny` if archived `True`
    "context": {},
}

res = decide_policyset(policyset, req)
print(res.get("decision", res))  # -> "permit"
```

## Hot reloading
Default algorithm is:
```python
from rbacx import Guard, HotReloader
from rbacx.store import FilePolicySource

guard = Guard(policy={})
mgr = HotReloader(guard, FilePolicySource("policy.json"), initial_load=True)
mgr.check_and_reload()        # initial load
mgr.start(10)  # background polling thread
```

If you want to test, try this:
> ⚠️ Important: this example creates a file on disk. You also can rewrite it with TempFile (tempfile.NamedTemporaryFile)
```python
import json
import time
from rbacx import Action, Context, Guard, HotReloader, Resource, Subject
from rbacx.store import FilePolicySource

# create a tiny policy file next to the script
policy_path = "policy.json"
json.dump({
    "algorithm": "deny-overrides",
    "rules": [{
        "id": "allow_public_read", "effect": "permit", "actions": ["read"],
        "resource": {"type": "doc", "attrs": {"visibility": ["public"]}}
    }]
}, open(policy_path, "w", encoding="utf-8"))

guard = Guard({})
mgr = HotReloader(guard, FilePolicySource(policy_path), initial_load=True)
mgr.check_and_reload()  # initial load

print(guard.evaluate_sync(
    subject=Subject(id="u1", roles=["reader"]),
    action=Action("read"),
    resource=Resource(type="doc", id="1", attrs={"visibility": "public"}),
    context=Context(),
).effect)  # -> "permit"

# update policy and wait 3 second for reload
json.dump({
    "algorithm": "deny-overrides",
    "rules": [{"id": "deny_all", "effect": "deny", "actions": ["*"], "resource": {"type": "doc"}}]
}, open(policy_path, "w", encoding="utf-8"))
mgr.start(3)  # starting polling
time.sleep(3)

print(guard.evaluate_sync(
    subject=Subject(id="u1", roles=["reader"]),
    action=Action("read"),
    resource=Resource(type="doc", id="1", attrs={"visibility": "public"}),
    context=Context(),
).effect)  # -> "deny"
```

## Quick links
- 📌 [1.x → 2.0 migration](docs/migration_1_to_2.md)
- 📌 [Deprecation Policy](DEPRECATION.md)
- 🛡️ [API Stability Guarantees](API_STABILITY.md)
- 🔐 [Security Policy](SECURITY.md)
- 🤝 [Code of Conduct](CODE_OF_CONDUCT.md)

## Packaging
- We ship `py.typed` so type checkers pick up annotations.
- Publishing is automated: a GitHub Release verifies that complete CI (Python
  3.10–3.13, live integrations and 100% measured coverage) has passed on the
  **exact tagged commit** from `main`. It does not reinstall all optional SDKs
  at release time; it builds and smoke-tests a minimal wheel before uploading
  via PyPI Trusted Publishing.
- Before tagging, run `python -m build` and `python scripts/check_dist_artifacts.py dist`;
  the release workflow also verifies the tag matches the artifact version.

## License
MIT
