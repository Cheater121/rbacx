# Decision Caching

Decision caching speeds up repeated authorization checks by storing raw policy-evaluation results for a short time (TTL). This reduces latency and load on your policy and attribute sources, especially for “hot” endpoints. Caching is **optional** and configured per `Guard` instance.

---

## Current capabilities

- **Optional, per-Guard.** Caching is disabled by default; you enable it explicitly in the `Guard` constructor. Each Guard has a unique cache-key namespace, even if multiple Guards use the same backend.
- **Opaque keys.** Request attributes are never included in the backend key as plaintext. `Guard` computes an HMAC-SHA256 digest of the normalized evaluation environment using a fresh 256-bit secret per Guard. The cache key contains only the Guard namespace, the policy ETag, a format marker and the digest.
- **Pluggable interface.** Any implementation compatible with `AbstractCache` can be used; a simple in-memory **LRU+TTL** implementation is available for single-process scenarios.
- **TTL on write.** Controlled with the `cache_ttl` parameter (seconds).
- **Automatic invalidation on policy updates.** When the policy changes, the cache is cleared to avoid serving decisions produced by outdated rules.
- **Safe policy replacement.** `Guard` copies policies on creation and
  replacement. Mutating the dict originally passed to `Guard`, or the copy
  returned by `guard.policy`, never invalidates the cache or changes the live
  rules. To publish changes, call `guard.set_policy(new_policy)`; direct
  assignment to `guard.policy` is also routed through safe replacement.
- **Manual clear.** Use `guard.clear_cache()` to purge cached decisions proactively.
- **Invalid policy state.** A rejected policy replacement clears the decision cache and blocks permits by default, even when the last valid policy has cached grants. An explicitly configured `on_invalid_policy="keep_last_valid"` is the only opt-out.
- **ReBAC revocation safety.** With `relationship_checker` alone, `Guard` bypasses cross-request decision caching. An **explicit** `acl_revision` callback enables revision-scoped caching. The token must change whenever effective ACL permissions change. Missing/invalid/unavailable revisions deny access instead of serving cached permits.

> Note: a Guard namespace and HMAC secret are unique for each Guard lifetime; cached entries are deliberately not shared across instances or restarts. Keys written by earlier RBACX versions are not reused. A backend shared by Guards may still be cleared globally by `clear_cache()`/`set_policy()` depending on its implementation. The in-memory cache works **within a single process/worker**. For multi-process or distributed deployments use `RedisCache` (see below) or another external cache implementation.

---

## Quick start

### Enable caching

```python
from rbacx import Action, Context, Guard, Subject, Resource
from rbacx.core.cache import DefaultInMemoryCache

policy = {
    "algorithm": "deny-overrides",
    "rules": [
        {
            "id": "doc_read",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "doc", "attrs": {"visibility": ["public", "internal"]}},
            "roles": ["reader", "admin"],   # shorthand for hasAny on subject.roles
            # equivalent (legacy syntax):
            # "condition": {"hasAny": [ {"attr": "subject.roles"}, ["reader", "admin"] ]},
            "obligations": [ {"type": "require_mfa"} ]
        },
        {"id": "doc_deny_archived", "effect": "deny", "actions": ["*"],
         "resource": {"type": "doc", "attrs": {"archived": True}}}
    ],
}

default_cache = DefaultInMemoryCache(maxsize=2048)
guard = Guard(
    policy=policy,
    cache=default_cache,           # in-memory LRU for single-process setups
    cache_ttl=300,                 # decision TTL in seconds
)

decision = guard.evaluate_sync(
    subject=Subject(id="u1", roles=["reader"]),
    action=Action("read"),
    resource=Resource(type="doc", id="42", attrs={"visibility": "public"}),
    context=Context(attrs={"mfa": True}),
)

# Manual cache purge if needed:
guard.clear_cache()
```

### When it clears automatically
- On **policy updates** via the core API, to avoid serving decisions based on old rules.

---

## ReBAC ACL revisions

ReBAC caching is **opt-in**. A revision provider must read a strongly consistent,
**shared** ACL generation from the same authoritative mutation pipeline as the
permissions store. The generation must advance on *every* change affecting
relationships, group membership, caveats, or other permission-defining state;
**never reuse** earlier revision values (including after restores).

```python
from rbacx import Guard
from rbacx.core.redis_cache import RedisCache

# Implemented by your application. Read from an authoritative shared store.
# Publish each ACL mutation and its revision as one atomic commit.
def current_acl_revision() -> int:
    value = redis_client.get("acl:global_revision")
    if value is None:
        raise RuntimeError("ACL revision unavailable")
    return int(value)

guard = Guard(
    policy,
    relationship_checker=checker,
    cache=RedisCache(redis_client, prefix="rbacx:"),
    acl_revision=current_acl_revision,
    cache_ttl=60,
)
```

A synchronous revision callback runs in a worker thread; an async callback
is awaited directly. It must return a non-empty `str` or `int` of bounded size.
`bool`, `None`, errors, or malformed values cause `deny` with
`reason="acl_revision_unavailable"`. The revision is read before and after the
cache lookup/evaluation. If it changes, RBACX retries up to two times;
continuous churn produces `deny` with `reason="acl_revision_changed"`.
The bounded retry loop makes at most three evaluations (two retries), with no
implicit success if all attempts observe a changing revision.
No result from a failed/changing revision is stored in the cache.

The revision and request values are included **only inside the HMAC input**,
not exposed in Redis key names. A revision change makes older keys unreachable;
regular TTL removes their entries later. Each `Guard` retains its independent
namespace and HMAC secret, so cache entries are *not shared between Guards* even
when they use the same Redis server. Revision checking still happens for every
request and is not free.

**Consistency requirement:** a revision returned by the source must describe
exactly the ACL snapshot consulted by the checker. A disconnected counter,
non-atomic revision publication, eventually consistent replicas, stale provider
caches, or a token that doesn't advance on revocation **cannot** guarantee
immediate revocation, even with double-reading. If you cannot meet this
contract, omit `acl_revision` and use the safer default: no ReBAC decision
caching. Concurrent ACL updates can still occur after the final revision read;
for strict linearizable checks, use a backend offering snapshot-consistent
permission evaluation and revision tokens.

## Redis cache adapter

For multi-process or multi-host deployments use `RedisCache` from
`rbacx.core.redis_cache`.  Install the extra first:

```bash
pip install "rbacx[cache-redis]"
```

```python
import redis
from rbacx import Guard
from rbacx.core.redis_cache import RedisCache

client = redis.Redis(host="localhost", port=6379, db=0)

guard = Guard(
    policy=policy,
    cache=RedisCache(
        client,
        prefix="rbacx:",  # key prefix — avoids collisions with other data
        default_ttl=300,  # seconds; can be overridden per set() call
    ),
)
```

### TTL precedence

1. Explicit `ttl` passed by `Guard` via `cache.set(key, value, ttl=N)` — wins
2. `default_ttl` set on `RedisCache(...)` — fallback
3. No TTL — key never expires

### Behaviour on Redis failures

All operations (`get`, `set`, `delete`, `clear`) catch exceptions and log them
at `DEBUG` level.  A Redis outage is treated as a cache miss — authorisation
decisions are still computed correctly, just without the cache speedup.

### Notes

- Serialisation uses `json` (not `pickle`) — safe and auditable.
- `clear()` uses `SCAN` with a prefix glob — never `FLUSHDB`.  Safe to call on
  a shared Redis instance **only when independent cache prefixes do not
  overlap**. For example, use `rbacx:team-a:` and `rbacx:team-b:` as siblings;
  **do not** use `rbacx:` and `rbacx:team-b:` for independent caches, because
  clearing `rbacx:*` also deletes keys under `rbacx:team-b:*`.
- `redis-py` clients are thread-safe by default; no additional locking is
  needed.
- Works with `redis.Redis`, `redis.cluster.RedisCluster`, and any compatible
  client that implements `get`, `set`, `setex`, `delete`, and `scan_iter`.

---

## Implementing your own cache

A custom cache must conform to the `AbstractCache` protocol. Below is a description of what each method is expected to do (no external dependencies, no specific backend implied):

- **`get(key: str) -> Optional[Any]`**
  Return the stored decision for the given key, or `None` if the entry is missing or expired.
  The key is an **opaque string** produced by `Guard`; do not parse or reinterpret it.

- **`set(key: str, value: Any, ttl: Optional[int]) -> None`**
  Store the decision for the key and **honor the TTL** (seconds). If TTL is missing or non-positive, treat it as “no expiration” or follow your implementation’s policy.
  Ensure the value you store can be returned as-is by `get`.

- **`clear() -> None`**
  Clear all entries for the current instance/namespace. The core uses this during policy replacement and for explicit manual clears.

- *(optional)* **`delete(key: str)` / `invalidate(key: str)`**
  Targeted invalidation for a single key. Not required by the core (which relies on `clear()` and TTL), but may be useful in your environment.

### Implementation notes (to remain stable over time)

- **Resilience.** Cache errors must not break authorization. On failures, behave as if there’s a miss (`get` returns `None`; `set/clear` swallow transient errors).
- **Always respect TTL.** TTL is the guardrail against stale decisions lingering indefinitely.
- **Treat keys as a black box.** Do not add semantics or derive data from keys. This keeps the cache robust to future key format changes.
- **Data safety.** Core-generated cache **keys** are HMAC-protected, so user IDs, tenant IDs, resource attributes and request context do not appear in Redis key names. A plain SHA-256 digest would still allow offline guessing of low-entropy values, hence the per-Guard HMAC secret. The secret is ephemeral and is not configurable or persisted; cross-process cache hits are intentionally unsupported. Cache **values**, logging sinks and metrics may still contain sensitive metadata: restrict backend access, use TLS, avoid verbose value logging, and set suitable retention/TTL policies.
- **Scaling.** For distributed backends, use stable serialization and predictable TTL semantics.
- **Stampede mitigation.** For “hot” keys, consider small TTL jitter or a “serve stale then revalidate” approach to avoid synchronized expirations.
- **Optional observability.** If feasible, expose simple hit/miss and size indicators to tune TTL and capacity.
- **Strict mode (default since 2.0).** With `strict_types=True`, the engine injects `__strict_types__` into the env, so cache keys differ from explicit legacy `strict_types=False` mode. See [Types](types.md).
- **Explain mode.** With `explain=True`, the engine injects `__explain__` into the env, so cache keys for traced evaluations differ from non-traced ones.  A cached non-traced result will not be served for a traced request and vice versa, ensuring `Decision.trace` is always consistent with the flags passed.

---

## Best practices (what to watch for)

- **Prefer short TTLs for authorization.** Rights and attributes change; short TTLs reduce the desynchronization window.
- **Invalidate on policy change.** The core already performs automatic clearing — keep it enabled.
- **Do not rely on the cache for correctness.** Decisions must be computed correctly without a cache; caching is an optimization only.
- **Mitigate cache stampedes.** Use TTL jitter and/or serve-stale-then-revalidate for hot keys; avoid synchronized expiry of many entries at once.
- **Be cautious with negative caching.** Caching `deny` improves load but may widen the “false deny” window immediately after granting new rights.
- **Scope & safety.** In-memory cache scope is a single process; external caches require proper access controls and data lifecycle policies. Cached non-ReBAC decisions remain scoped to a single Guard instance.
- **ACL revocation.** Without `acl_revision`, `Guard` bypasses the decision cache for ReBAC. With an authoritative revision callback, cached decisions are scoped to that revision and checked twice per evaluation. This does **not** invalidate caches maintained inside third-party ReBAC providers. See [ACL revisions](#rebac-acl-revisions).
