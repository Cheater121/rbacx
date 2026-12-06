# SpiceDB / Authzed Provider

Install: `pip install "rbacx[rebac-spicedb]"`

```python
from rbacx.rebac.spicedb import SpiceDBChecker, SpiceDBConfig

cfg = SpiceDBConfig(
    endpoint="localhost:50051",  # gRPC endpoint
    insecure=True,               # plaintext gRPC for local/dev; use TLS in prod
    token=None,                  # optional Bearer token (Authorization: Bearer <token>)
    timeout_seconds=0.2,         # per-check RPC timeout in seconds
    prefer_fully_consistent=False,  # optional stronger consistency
)

checker = SpiceDBChecker(cfg)    # sync by default; optional async if available
```

* Uses gRPC **PermissionService.CheckPermission**; a check is permitted when `permissionship == PERMISSIONSHIP_HAS_PERMISSION`.
* Supports **bulk evaluations** via **BulkCheckPermissions** to reduce round-trips.
* Sync by default; **async mode** can be used **if** your environment provides an async client (e.g., `authzed` async stubs). Otherwise, use the sync client.

See `deploy/compose/spicedb/README.md` for the local Compose walkthrough and
`deploy/compose/spicedb/demo.py`.
For general Docker install docs, see the official guide.

---

## Configuration notes

* **Consistency**
  You can request consistency using a **ZedToken** (`at_least_as_fresh`) or force **`prefer_fully_consistent=True` in `SpiceDBConfig`**. Prefer ZedTokens for better cache hit rates and lower latency where possible.

* **Context & caveats**
  ReBAC **context** is forwarded to SpiceDB as a `google.protobuf.Struct`, enabling evaluation of **caveats** defined in your schema.

* **TLS vs insecure**
  `insecure=True` uses a plaintext (non-TLS) **synchronous** channel (suitable for local Docker/CI) and a raw bearer token; otherwise, use a TLS client with bearer credentials for production. Requesting `async_mode=True` with `insecure=True` does not activate the asynchronous client.

* **Async client (optional)**
  With `async_mode=True` and `insecure=False`, RBACX uses the `authzed.api.v1.AsyncClient` when available. Await individual checks and batch results; this mode requires TLS credentials. With `insecure=True`, checks remain synchronous.

---

## Batch Check

When checking many `(subject, relation/permission, resource)` tuples, **synchronous mode** makes sequential `CheckPermission` requests. In **asynchronous mode**, the checker uses **BulkCheckPermissions** in one request if the client implements it, otherwise falls back to concurrent single checks:

```python
pairs = [
    ("user:alice", "viewer", "document:doc1"),
    ("user:alice", "editor", "document:doc1"),
    ("user:alice", "owner",  "document:doc1"),
]

results: list[bool] = checker.batch_check(pairs)
# Synchronous mode returns booleans in input order.
# In asynchronous mode, await checker.batch_check(pairs).
```

Use a single **ZedToken** across a batch/flow for consistent reads.

---

> Read more:
> * [PermissionService (gRPC) — CheckPermission / CheckBulkPermissions](https://buf.build/authzed/api/file/main%3Aauthzed/api/v1/permission_service.proto)
> * [Consistency & ZedTokens](https://authzed.com/docs/spicedb/concepts/consistency)
> * [Caveats & context](https://authzed.com/docs/spicedb/concepts/caveats)
> * [Install SpiceDB with Docker](https://authzed.com/docs/spicedb/getting-started/install/docker)
