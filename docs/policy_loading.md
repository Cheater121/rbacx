
# Policy loading (hot reload)

RBACX supports hot-reloading policies from external sources via a production-grade reloader.

- A policy source implements the `PolicySource` protocol (sync **or** async):
  `load() -> Dict[str, Any] | Awaitable[Dict[str, Any]]` and `etag() -> Optional[str] | Awaitable[Optional[str]]`.
- The `HotReloader` watches a source and applies a newly loaded policy to a running `Guard` when its ETag changes. For sources whose `etag()` checks the underlying storage (File/S3), it checks the ETag first. For `HTTPPolicySource`, `etag()` is only a local snapshot: the reloader issues a conditional HTTP GET **on every poll** (with `If-None-Match` when available), then compares the returned ETag. If the ETag is absent, it loads/applies on every poll.

---

## When to use

- You want changes to JSON or dict policies to be picked up **without restarting** your application.
- You use file/HTTP/S3 (or any custom) policy storage and want **automatic** or **manual** checks for updates.
- You want resilient reloads with **exponential backoff + jitter** after errors to avoid thundering herds.

---

## Quick examples

### 1) Safe startup (recommended)
Ensures a valid policy is loaded at boot, then enables background polling.

```python
from rbacx import Action, Context, Guard, Resource, Subject
from rbacx.store import FilePolicySource
from rbacx import HotReloader

guard = Guard(policy={})
source = FilePolicySource("policy.json")

reloader = HotReloader(guard, source, initial_load=True, poll_interval=2.0)

# Synchronously load whatever is in policy.json right now
reloader.check_and_reload()        # returns True on first load

# Then keep watching for changes in the background
reloader.start()
# ...
reloader.stop()
```

### 2) Legacy behavior (no initial load)
With File/S3 sources, the first check is a NO-OP unless the policy changes (backwards-compatible default). For a fresh HTTP source with no cached ETag, the first check fetches the policy.

```python
reloader = HotReloader(guard, source, initial_load=False)
reloader.check_and_reload()        # likely False until ETag changes
```

### 3) Force a one-time load (ignore ETag)
Useful for bootstrap/migrations.

```python
reloader = HotReloader(guard, source)
reloader.check_and_reload(force=True)
```

### 4) Force initial load via `start()`
Performs a synchronous load before the thread starts.

```python
reloader = HotReloader(guard, source, initial_load=False)
reloader.start(initial_load=True, force_initial=True)
```

Steps:
1) Start with an initial or empty policy
2) Choose source (Local filesystem in examples)
3) Create the reloader (optionally enable `initial_load`)
4) Optional: force a one-time check at startup
5) Optional: run background polling
6) Your app runs between `start()` and `stop()`

---

## HotReloader API

```python
from rbacx import HotReloader
```

### Constructor parameters

| Parameter | Description |
| --- | --- |
| `guard` | The `rbacx.core.engine.Guard` instance to update. |
| `source` | Any `PolicySource` (File, HTTP, S3, custom, …). |
| `initial_load: bool = False` | If `True`, **do not** prime the ETag so the first `check_and_reload()` loads the current policy. If `False` (default), the first check is a NO-OP only when an ETag is already known and unchanged; a fresh HTTP source still sends a GET. |
| `poll_interval: float = 5.0` | Default polling interval (seconds) used by `start()`. |
| `on_source_error: str = "deny"` | **2.0.0 default:** detected network, availability and transient I/O errors mark `Guard.policy_state` as `STALE` and immediately deny (`reason="stale_policy"`). An explicit `"keep_last_valid"` permits using the last policy during such outages. Invalid policy data remains a separate `INVALID` state. |
| `max_staleness: float | None = None` | Independent maximum number of seconds since the last **successful upstream confirmation**. `None` (unchanged default) does **not** impose a time-based cutoff if polling stops; a finite positive value denies (`reason="stale_policy"`) after expiry even with `on_source_error="keep_last_valid"` or when no polling occurs. |

### Methods

- `check_and_reload(*, force: bool = False) -> bool`
  Checks for updates (ETag-first for File/S3; conditional GET for HTTP), applying the policy only when changed.
  If `force=True`, loads and applies **regardless** of ETag. Returns `True` if a reload occurred.

- `start(interval: float | None = None, *, initial_load: bool | None = None, force_initial: bool = False) -> None`
  Starts background polling.
  - `interval` overrides the constructor’s `poll_interval`.
  - `initial_load` overrides the constructor’s flag **just for this start**.
  - If `initial_load` is truthy and `force_initial=True`, performs a synchronous load before starting the thread (ETag ignored for that initial load).

- `stop(timeout: float | None = 1.0) -> None`
  Signals the background poller to stop and waits up to `timeout` seconds for the
  current check (default 1 second; `None` waits indefinitely). The wait occurs
  **without holding the reloader's internal lock**, so a worker completing its
  last check can obtain that lock and exit. On a timeout, the live worker remains
  tracked and a later `stop()` can wait for it again. Calling `stop()` from the
  worker itself is safe: it signals shutdown without trying to join itself.

### Diagnostics / properties

- `last_etag` — most recently seen ETag from the source.
- `last_reload_at` — timestamp of the last successful reload.
- `last_error` — the last exception encountered (if any).
- `suppressed_until` — time until which further attempts are delayed after errors (exponential backoff with jitter).
- `diagnostics` — immutable `ReloadDiagnostics` snapshot for health endpoints and
  monitoring. Contains the current `policy_state` (including lazy freshness
  expiry), cumulative `confirmations`/`reloads`/`errors`, `consecutive_errors`,
  fixed-category `last_error_kind` (`invalid_policy`, `not_found`, `source_error`
  or `None`), `seconds_since_confirmation`, `retry_after_seconds` and `polling`.
  It intentionally excludes source paths, ETags, exception text and policy data.
  Counters are process-local and reset at restart; time measurements use a
  monotonic clock. The initial ETag priming mode (`initial_load=False`) does
  **not** count as a successful policy confirmation until a real load occurs.
  A subsequent unchanged ETag does count after a real load. An unsuccessful
  check never extends the freshness timer.


---

## Typical reload cycle

1. File/S3/custom ETag-first sources: ask `etag()` for the current version; call `load()` only if it differs (or is unknown).
2. HTTP/cached-ETag sources: call `load()` to issue a conditional GET, then read the updated `etag()`; a `304` keeps the cached policy and results in no Guard update when the ETag matches.
3. Parse the source (optionally validating at the source when `validate_schema=True`). `Guard` **always validates on activation by default**, regardless of source configuration. `HTTPPolicySource` commits its own cache and ETag only after its configured source-level checks pass; `HotReloader.last_etag` advances only after successful activation on Guard. A response without ETag clears a previously cached HTTP validator.
4. Apply the policy to `guard` **only after a successful changed load**.
5. On invalid JSON/YAML, invalid schema, or invalid rules, the candidate is rejected and `Guard` transitions to `INVALID`. **By default, every access decision is `deny` with `reason="invalid_policy"`**, even though the last valid snapshot is retained in memory for diagnosis/recovery. The reloader records `last_error`, does not advance its last accepted ETag, and retries with backoff.
6. On network/availability/I/O failure, the state is `STALE` rather than `INVALID`. **Since 2.0.0, the default `on_source_error="deny"` immediately denies** with `reason="stale_policy"`. The legacy behavior requires an explicit `on_source_error="keep_last_valid"`. If a source error occurs while already `INVALID`, the validation state is preserved, but deny-on-source-error still takes precedence over an explicit invalid-policy fallback. Recover on a successful reload or confirmed unchanged ETag.
7. On a subsequent valid policy, the state returns to `ACTIVE` and authorization uses the new revision. An unchanged ETag will not silently clear `INVALID`; the candidate must be revalidated first.

### Bounding the age of remote policies

The new `on_source_error="deny"` default fails closed **only after a source
error is detected by a reload check**. Without polling, the Guard cannot know
that the upstream source has changed or become unreachable. The unchanged
`max_staleness=None` default imposes no absolute age limit. For production
remote policies, set a positive, finite `max_staleness` in **seconds** to
bound the unconfirmed-policy lifetime even when polling stops. If you choose
the old outage behavior, opt into `"keep_last_valid"` explicitly:

```python
guard = Guard(initial_policy)
reloader = HotReloader(
    guard,
    source,
    initial_load=True,
    poll_interval=5.0,
    on_source_error="keep_last_valid",
    max_staleness=60.0,
)
reloader.check_and_reload()  # confirm the authoritative revision at startup
```

The timer uses a **monotonic clock** and starts when the reloader is created.
A preloaded Guard policy may be used for no longer than this initial grace
period without a successful remote check. When the limit is configured, the
**first poll always loads and validates** the upstream policy, even with
`initial_load=False`, because a primed ETag alone does not establish that the
bootstrap Guard policy matches the upstream revision. A successful policy
load or a confirmed **unchanged** ETag on subsequent polls renews the timer. Errors, suppressed/backoff
checks and local `guard.set_policy(...)` calls do **not** count as remote
confirmation. On expiry, evaluations (including cached and `explain` calls)
return `deny`, `reason="stale_policy"`, even if the polling worker has stopped.
`Guard.policy_state` changes to `STALE` (unless already `INVALID`), and the
transition emits one security log event per expiry period. The last source
error remains available through `Guard.policy_error`; if there was no source
error, it becomes `TimeoutError`. Successful remote confirmation resets the
deadline and restores `ACTIVE`. An invalid candidate still takes precedence
with `reason="invalid_policy"` under the default fail-closed configuration.

This option assumes a **single authoritative source per Guard**. With multiple
reloaders, use separate Guard instances or coordinate one external freshness
policy; individual reloaders must not be allowed to vouch for a different
source's revision. As with all polling designs, a stale-but-not-yet-expired
policy may temporarily retain grants that were revoked upstream. Choose a
limit consistent with the maximum acceptable revocation delay and monitoring.

For custom sources where `etag()` merely reports the last successful `load()` result, set `etag_requires_load = True` on the source class. Without this marker, `HotReloader` assumes `etag()` checks the upstream state independently and may miss changes. HTTP polling is subject to the configured interval; it does not guarantee immediate revocation. In the async API, blocking HTTP, S3 and file I/O is dispatched to worker threads.

---

## Policy validity and Guard states

Policy schema validation is now on by default for `Guard(policy)` and every
`guard.set_policy(...)` / `guard.update_policy(...)` call. Startup with an
invalid policy raises `PolicyValidationError`. The empty dictionary `{}` is
preserved as an explicitly supported deny-all bootstrap policy. Missing
`resource` remains a valid legacy wildcard selector, but malformed/missing
`effect` or `actions` is invalid.

`Guard.set_policy()` atomically publishes the active policy snapshot, its
ETag and its compiled evaluator under an internal lock. With multiple
**concurrent writers**, another successful `set_policy()` may replace a
writer's update immediately after that call returns. Consequently, a later
read of `guard.policy_etag` need not match that writer's own input; it reports
the latest published generation. Coordinate writers at the application level
when they must observe or preserve their own update across multiple calls.

When a **replacement** is invalid, `set_policy()` raises
`PolicyValidationError` **and** changes `guard.policy_state` to `"INVALID"`;
subsequent evaluations return a denied `Decision` with `reason="invalid_policy"`.
The last valid snapshot remains available through `guard.policy`, but is not
used for authorization. `guard.policy_error` exposes the recorded exception.
Clearing this state requires successful activation of a valid policy:

```python
from rbacx import Guard
from rbacx.core.engine import PolicyValidationError


guard = Guard({"rules": []})
try:
    guard.set_policy(candidate)
except PolicyValidationError:
    assert guard.policy_state == "INVALID"
    # Audit/alert the failure; the Guard now denies authorization requests.
```

Applications that **explicitly** choose availability over fail-closed
updates may construct `Guard(policy, on_invalid_policy="keep_last_valid")`.
The state still reports `INVALID` and `policy_error` still records the failure,
but the last accepted policy continues to be evaluated. This mode can preserve
revoked privileges and should not be used by default. It is not the same
setting as `HotReloader(on_source_error=...)`, which controls network failures.

The `validate_policy=False` constructor option is an unsafe migration/testing
escape hatch for custom policy shapes; do not use it to bypass production
policy validation. JSON Schema validation requires `jsonschema`, now installed
with the base `rbacx` distribution. The schema accepts role shorthand with
`roles: []` as an inert constraint and supports attribute references in
`in`/`contains` expressions, matching runtime semantics.

---

## Integration with web frameworks

### ASGI middleware & on-request checks

Use `HotReloader` with your middleware to check for changes before handling requests, or rely solely on background polling.

```python
from rbacx.adapters.asgi import RbacxMiddleware
from rbacx import Action, Context, Guard, Resource, Subject
from rbacx.store import FilePolicySource
from rbacx import HotReloader
from litestar import Litestar, get
from litestar.middleware import DefineMiddleware

guard = Guard(policy={})
reloader = HotReloader(guard, FilePolicySource("policy.json"), initial_load=True, poll_interval=2.0)
reloader.check_and_reload()  # ensure policy is present at startup
reloader.start(initial_load=False)  # background polling; stop on app shutdown

def build_env(scope):
    headers = dict(scope.get("headers", []))
    user_id = headers.get(b"x-user", b"anonymous").decode("utf-8")
    return (
        Subject(id=user_id),
        Action(scope.get("method", "GET").lower()),
        Resource(type="endpoint", id=scope.get("path", "/")),
        Context(),
    )

@get("/secure")
def secure() -> dict:
    # Authorization was evaluated by the outer ASGI middleware
    return {"ok": True}

app = Litestar(
    route_handlers=[secure],
    middleware=[DefineMiddleware(RbacxMiddleware, guard=guard, build_env=build_env)],
)
```

`RbacxMiddleware` does not accept a `policy_reloader` argument: the background
`HotReloader` is managed separately. Stop it with `reloader.stop()` at
application shutdown. `mode="enforce"` requires `build_env`; if a route
or dependency already checks access, use explicit `mode="inject"` instead.

To reduce detection latency, call `reloader.check_and_reload()` before request handling or use a shorter background polling interval. For HTTP this performs a network request on each check (normally a small `304` response), not a cheap in-memory ETag check.

---

## Supported `PolicySource` types

Out of the box, RBACX provides:

- **FilePolicySource** — local JSON file or dict snapshot.
- **HTTPPolicySource** — HTTP/HTTPS endpoint (ideal with ETag or Last-Modified validators).
- **S3PolicySource** — Amazon S3 objects with ETag-based change detection.

Any custom source that implements `load()` and `etag()` is supported.

---

## Operational guidance

- **Atomic writes** (file sources): write to a temp file and `rename` to avoid readers seeing partial content.
- **Backoff & jitter**: on repeated failures, use exponential backoff **with jitter**; this avoids synchronized retries and thundering herds. RBACX’s reloader applies jitter by default.
- **Observability**: export metrics/counters for reload successes/failures and `last_reload_at`.
- **Fail-safe policy**: keep the last known good policy if a new load fails.
- **Security defaults**: default-deny policies are recommended until the first valid policy is loaded.

---


## Sync vs Async usage

`HotReloader` exposes both a synchronous and an asynchronous API:

- `check_and_reload(...)` — **sync wrapper** over the async core for Flask/CLI and other synchronous callers. It may be invoked from an event-loop thread for legacy compatibility, but **blocks that thread while waiting for completion**. Do not call it from an async request handler.
- `check_and_reload_async(...)` — **async-native** method for ASGI/async tasks. Native `async def` source methods run on the event loop; synchronous `load()` and `etag()` methods (including file/HTTP/S3 I/O) run in `asyncio.to_thread` so they do not block it. Sync source methods must tolerate invocation from worker threads.

When `HotReloader(..., initial_load=False)` is constructed inside an active event loop, the initial synchronous ETag probe is deferred to the first `await check_and_reload_async()`; this preserves legacy startup semantics without blocking construction. For a cached-ETag source such as HTTP, the first check still issues the normal conditional GET. For synchronous construction, the initial ETag priming behavior is unchanged.

`start(initial_load=True)` performs a **synchronous** initial check. From async startup hooks, prefer `await reloader.check_and_reload_async(force=True)` followed by `reloader.start(initial_load=False)` to avoid blocking startup.

Examples:

**Sync (Flask/CLI/Celery)**

```python
reloader = HotReloader(guard, source)
changed = reloader.check_and_reload()
```

**Async (FastAPI background task / asyncio)**

```python
reloader = HotReloader(guard, source)
changed = await reloader.check_and_reload_async()
```

## Deprecated API

- `ReloadingPolicyManager` is **deprecated** and kept only for compatibility. Constructing it emits a `DeprecationWarning` and a log warning; it delegates to `HotReloader` with legacy semantics (`initial_load=False`). Please migrate to `HotReloader`.
- `PolicyManager` from `rbacx.store.manager` has been **removed** (raises `ImportError` on import). Use `HotReloader` (plus a `PolicySource` such as `FilePolicySource`) instead.

---

## Changelog (excerpt)

- `HotReloader(..., initial_load: bool = False)` — new flag to control startup behavior.
- `check_and_reload(force: bool = False)` — new `force` parameter to bypass ETag.
- `start(..., initial_load: bool | None = None, force_initial: bool = False)` — optional synchronous load before the polling thread starts.
- `ReloadingPolicyManager` and `rbacx.store.manager.PolicyManager` — **deprecated**; use `HotReloader`.
