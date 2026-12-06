# OpenFGA Provider

Install: `pip install "rbacx[rebac-openfga]"`

```python
from rbacx.rebac.openfga import OpenFGAChecker, OpenFGAConfig

cfg = OpenFGAConfig(
    api_url="http://localhost:8080",     # e.g., https://api.fga.example
    store_id="01H...",                   # your Store ID
    authorization_model_id=None,         # optional: can be set here or per-check
    api_token=None,                      # optional: adds Authorization: Bearer <token>
)

checker = OpenFGAChecker(cfg)  # sync and async (httpx) are supported
```

* Uses REST endpoints **`POST /stores/{store_id}/check`** and **`POST /stores/{store_id}/batch-check`**; decisions read the `allowed` boolean from the response.
* The server-side **Batch Check** response normally uses a `result` **map** keyed by correlation IDs. RBACX also accepts legacy `results` maps and SDK-style `result` arrays, reorders replies into **`list[bool]`** matching the request order, and denies missing results. Verify your OpenFGA server supports `/batch-check` before enabling bulk use.

See `deploy/compose/openfga/` for a local Docker Compose and `deploy/compose/openfga/demo_openfga.py`.

---

## Configuration notes

* `authorization_model_id` (optional) can be set globally in `OpenFGAConfig` or overridden per request.
* `api_token` adds the `Authorization: Bearer <token>` header when your OpenFGA instance requires auth.
* The checker forwards **`context`** from RBACX to OpenFGA so **Conditions** (conditional relationship tuples) can evaluate it during checks.

---

## Batch Check

When checking many (user, relation, object) tuples:

```python
pairs = [
    ("user:alice", "viewer", "document:doc1"),
    ("user:alice", "editor", "document:doc1"),
    ("user:alice", "owner",  "document:doc1"),
]
results: list[bool] = checker.batch_check(pairs)
# Each value corresponds to the input triple at the same index.
# With an injected async httpx client, await checker.batch_check(pairs).
```

The provider sends a correlation ID per input. The OpenFGA REST API returns a `result` **map**; for compatibility RBACX also accepts a `results` map and a `result` array. These wire representations are internal: the public `batch_check` result is an ordered list of booleans.

---
> Read more:
> * [Concepts](https://openfga.dev/docs/concepts)
> * [Relationship Queries: Check, Read, Expand, and ListObjects](https://openfga.dev/docs/interacting/relationship-queries)
> * [Conditions](https://openfga.dev/docs/modeling/conditions)
