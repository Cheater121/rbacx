# Local ReBAC (built-in)

The local ReBAC provider ships with RBACX, requires no extra dependencies, and is ideal for tests, demos, and small apps.

It evaluates **relationship tuples** of the form:

```
subject --relation--> resource
```

where both `subject` and `resource` are string refs like `"type:id"` (e.g., `"user:alice"`, `"document:doc1"`). If `":"` is omitted, the default type is `"user"`.

---

## Userset primitives

Local userset-rewrite rules are built from these primitives (they can be nested in lists to mean “union”):

* `This()` — direct relation on the same object (subject has `relation` to the *current* resource).
* `ComputedUserset("relation")` — evaluate another relation **on the same object**.
* `TupleToUserset("tupleset", "computed_userset")` — follow an **object→object** edge from the current resource via `tupleset`, then evaluate `computed_userset` on the **target** object. A caveat on this edge must pass before traversal.

Type alias used in the API:

```python
UsersetExpr = This | ComputedUserset | TupleToUserset | list["UsersetExpr"]
```

---

## Building tuples and rules

```python
from rbacx.rebac.local import (
    InMemoryRelationshipStore,
    LocalRelationshipChecker,
    This, ComputedUserset, TupleToUserset, UsersetExpr
)

# 1) Relationship tuples (facts)
store = InMemoryRelationshipStore()

# Direct user→document relation
store.add("user:alice", "owner", "document:doc1")

# Object→object edges (the 'subject' holds the TARGET object)
# folder:f1 --parent--> document:doc1  (doc1 is inside folder f1)
store.add("folder:f1", "parent", "document:doc1")

# Group grants: document:doc1 --granted--> group:g1 (expressed as group:g1 'granted' document:doc1)
store.add("group:g1", "granted", "document:doc1")
# User membership in that group
store.add("user:alice", "member", "group:g1")

# 2) Userset rewrite rules per object type
rules: dict[str, dict[str, UsersetExpr]] = {
    "document": {
        # viewer is granted directly, or via owner, parent.folder.viewer, or group grants
        "viewer": [
            This(),
            ComputedUserset("owner"),
            TupleToUserset("parent", "viewer"),
            TupleToUserset("granted", "member"),
        ],
        "owner": [This()],
        # optional:
        "editor": [This(), ComputedUserset("owner")],
    },
    "folder": {
        "viewer": [This()],
    },
    "group": {
        "member": [This()],
    },
}

checker = LocalRelationshipChecker(
    store,
    rules=rules,
    # optional: caveat predicates registry, see below
    caveat_registry=None,
    # safety limits (defaults shown)
    max_depth=8,
    max_nodes=10_000,
    max_fanout=1_000,
    max_queue=10_000,
    deadline_ms=50,
)
```

> Tip: for common “viewer/editor/owner (+parent, +group grants)” patterns, see `rbacx.rebac.helpers.standard_userset(parent_rel=..., with_group_grants=True)`.

---

## Using `rel` in policy

Require that the request’s **subject** holds a given relation to the **resource**:

```json
{
  "algorithm": "deny-overrides",
  "rules": [
    {
      "id": "doc-read-if-viewer",
      "effect": "permit",
      "actions": ["read"],
      "resource": { "type": "document" },
      "condition": { "rel": "viewer" }
    }
  ]
}
```

Extended form (override subject/resource, pass per-check context merged into `context._rebac`):

```json
{
  "condition": {
    "rel": {
      "relation": "viewer",
      "subject": "user:alice",
      "resource": "document:doc1",
      "ctx": { "reason": "delegation" }
    }
  }
}
```

Wire it up:

```python
from rbacx import Guard  # or: from rbacx.core.engine import Guard

guard = Guard(policy, relationship_checker=checker)
```

See runnable examples in:

* `examples/rebac/rebac_local_demo.py`
* `examples/rebac/rebac_local_demo_with_helper.py`
* `examples/rebac/rebac_more_realistic_demo.py`

---

## Safety limits & caveats

`LocalRelationshipChecker` enforces traversal budgets to protect against
pathological or attacker-controlled relationship graphs:

* `max_depth` (default 8): maximum rewrite traversal depth.
* `max_nodes` (default 10,000): maximum visited states.
* `max_fanout` (default 1,000): maximum emitted transitions while expanding **one**
  state. Repeated edges count toward this budget, even if they lead to the same state.
* `max_queue` (default 10,000): maximum pending, distinct states in the BFS queue.
  Already visited/pending states are not queued again, including cycles.
* `deadline_ms` (default 50): time budget per check.

The BFS queue uses `collections.deque` rather than shifting a list. **Exceeding
`max_nodes`, `max_fanout`, `max_queue`, or the deadline returns `False`** for the
entire check; the checker does not authorize based on an arbitrarily truncated
prefix of the graph. Depth-limited branches are not traversed further.

These are safety budgets, not a way to express permissions. If a valid userset
requires traversing more than the configured limits, its result will be a
**false negative** (access denied). Set budgets to suit your graph size while
accounting for worst-case CPU and memory use; do not make them unlimited for
untrusted graphs. Caveat predicates should also be bounded by the application.

### Conditional tuples (caveats)

You can mark a tuple with a **caveat name** and provide a predicate via `caveat_registry`. The predicate receives the merged ReBAC context (`context._rebac` + `ctx` from the `rel` condition) and must return truthy/falsey.

```python
def is_business_hours(ctx: dict | None) -> bool:
    # your logic here (ctx may be None)
    return bool(ctx and ctx.get("hour", 0) in range(9, 18))

checker = LocalRelationshipChecker(
    store,
    rules=rules,
    caveat_registry={"business_hours": is_business_hours},
)

# Attach a caveat to a direct relation:
store.add("user:alice", "viewer", "document:doc1", caveat="business_hours")

# Caveats also apply to object→object edges used by TupleToUserset.
# This parent edge participates in document.viewer via folder.viewer only
# when its business_hours predicate returns true:
store.add("folder:f2", "parent", "document:doc2", caveat="business_hours")
store.add("user:alice", "viewer", "folder:f2")
```

In policy, pass `ctx` if needed:

```json
{ "rel": { "relation": "viewer", "ctx": { "hour": 10 } } }
```

Caveats are checked on **every traversed tuple**, including direct user relations and each object→object `TupleToUserset` edge. The predicate receives the context of the *current* check. An edge with a falsey, unregistered, or raising predicate cannot be traversed; an independent path whose caveats pass can still grant access. For multi-hop rewrites, all caveated edges on the successful path must pass.

Unknown caveats or exceptions inside predicates are treated as **False** (fail-closed). Previously, caveats on object→object edges were ignored, potentially exposing inherited permissions. If you rely on parent/group inheritance, check that your caveat registry and request context are configured correctly.

---

## Batch checks

```python
# Evaluates sequentially with a small per-call memo to avoid duplicate work.
results: list[bool] = checker.batch_check(
    [("user:alice", "viewer", "document:doc1"),
     ("user:alice", "owner",  "document:doc1")]
)
```

---

## Constructor (reference)

```python
checker = LocalRelationshipChecker(
    store,
    # rules[object_type][relation] -> UsersetExpr
    rules=rules,
    caveat_registry=None,
    max_depth=8,
    max_nodes=10_000,
    max_fanout=1_000,
    max_queue=10_000,
    deadline_ms=50,
)
```

* `InMemoryRelationshipStore.add(subject, relation, resource, caveat=None)` stores a tuple (optionally conditional).
* Direct relations are checked first; userset rewrites (`This`, `ComputedUserset`, `TupleToUserset`) expand the search **breadth-first** until a match is found or limits are hit.
* Timeouts/limits result in a **False** decision for that check.
