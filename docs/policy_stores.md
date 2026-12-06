# Policy stores

Policy sources implement a single protocol:

```python
from typing import Any, Dict, Optional, Protocol, Awaitable

class PolicySource(Protocol):
    def load(self) -> Dict[str, Any] | Awaitable[Dict[str, Any]]: ...
    def etag(self) -> Optional[str] | Awaitable[Optional[str]]: ...
```

Out of the box, three stores are available: **File**, **HTTP**, **S3**.

When used with `await HotReloader.check_and_reload_async()`, their synchronous
`etag()` and `load()` calls run in worker threads rather than blocking the
asyncio event loop. Direct `source.load()` and `source.etag()` calls remain
synchronous: do not call these directly on the event-loop thread. Use the async
reloader API in async applications. See [Policy loading](policy_loading.md).

---

## FilePolicySource (local file)

**Module:** `rbacx.store.file_store` (also re-exported from `rbacx.store`).

### Import & basic usage

```python
from rbacx.store import FilePolicySource

source = FilePolicySource("policy.json")  # path to a JSON file
doc = source.load()                       # policy as a dict
tag = source.etag()                       # string or None
```

### Behavior

* Loads JSON from a local file.
* `etag()` reflects the file content (suitable for change detection).
* If validation is enabled, it performs a schema check via `rbacx.dsl.validate`.

### Constructor options (core)

* `validate_schema: bool = False` — enable schema validation on `load()`.
* `include_mtime_in_etag: bool` - if needed "touch" changes detected (default `False`).

## Safe write utility

```python
from rbacx.store import atomic_write

atomic_write("policy.json", data='{"rules": []}', encoding="utf-8")
```

---

## HTTPPolicySource (HTTP/HTTPS)

**Module:** `rbacx.store.http_store`.
**Extra dependency:** `pip install "rbacx[http]"`.

### Import & basic usage

```python
from rbacx.store.http_store import HTTPPolicySource  # also re-exported from `rbacx.store`.

source = HTTPPolicySource("https://example.com/rbac/policy.json")
doc = source.load()   # dict; on 304 returns the last cached policy if available
tag = source.etag()   # last ETag (if provided by the server)
```

### Behavior

* Issues a GET request and, if a previous ETag is known, sends `If-None-Match`.
* On `304 Not Modified`, returns the previously cached policy if available; otherwise returns `{}` for a 304 received before any successful load. `HotReloader` skips applying a cached policy when its ETag is unchanged.
* `etag()` returns the **last cached** ETag, **not** a fresh HTTP check. When used with `HotReloader`, every scheduled poll performs a conditional GET; after a `304` no policy update occurs, while a changed ETag triggers a new policy. A server that does not return ETags causes a load on each poll.
* If schema validation is enabled (`validate_schema=True`), a parsed policy must pass the built-in schema before it is accepted. A failed parse or validation leaves **both** the last successful policy and its ETag unchanged; the next request still uses the last accepted `If-None-Match` value. No failed revision is marked as seen.
* A successful `200` response with no ETag (or an empty ETag) clears any previously cached ETag. Subsequent polls then fetch normally rather than sending a validator for an older policy.
* Schema validation is **opt-in**. With the default `validate_schema=False`, any successfully parsed policy mapping is cached; consider enabling validation when loading untrusted or remotely managed policies.

### Constructor options

* `headers: dict[str, str] | None = None` — additional HTTP headers.
* `validate_schema: bool = False` — when `True`, the store validates the parsed policy during `load()`.

**Security parameters** (all keyword-only; `block_private_ips=True` is a breaking default in 2.0.0):

* `verify_ssl: bool = True` — TLS certificate verification, passed as `verify=` to `requests.get`.
* `timeout: float = 5.0` — request timeout in seconds.
* `allow_redirects: bool = True` — whether to follow HTTP redirects.
* `allowed_schemes: tuple[str, ...] = ("http", "https")` — URL scheme whitelist; raises `ValueError` at construction for any other scheme. Pass `("https",)` to enforce HTTPS-only.
* `block_private_ips: bool = True` — **default-on SSRF protection**: reject non-global IPv4/IPv6 literals and resolve hostnames at TCP-connection time. If **any** DNS response is non-global, loading fails without opening a socket. Connections use the validated numeric socket address (no second DNS lookup). The mode disables ambient proxies, rejects custom `Host` headers and restricts redirects to the **same origin**. For a trusted internal policy service, explicitly set `block_private_ips=False`; this restores the legacy transport and disables protected socket pinning.

---

## S3PolicySource

**Module:** `rbacx.store.s3_store` (also re-exported from `rbacx.store`).
**Requires:** `boto3` (and optionally `botocore` for advanced client tuning).

### Import & basic usage

```python
from rbacx.store import S3PolicySource

source = S3PolicySource("s3://my-bucket/policies/rbac.json")
doc = source.load()   # JSON document from S3 as a dict
tag = source.etag()   # string or None (depending on the strategy)
```

### Change-detection strategies

The `change_detector` parameter selects the source of the "change tag":

* `"etag"` (default) — uses ETag from `HeadObject`.
* `"version_id"` — uses `VersionId` (bucket versioning must be enabled).
* `"checksum"` — uses `GetObjectAttributes(..., ObjectAttributes=['Checksum'])` if object checksums are enabled.

If a strategy is unavailable for a particular bucket/object, use `"etag"` (the most compatible option).

### Options (core)

* `validate_schema: bool = False` — validate the policy against the schema on `load()`.

**Network/client parameters:**

* You can pass a prepared `boto3.Session`.
* Timeouts/retries can be tuned via `botocore.config.Config`.
* Additional client parameters are accepted (e.g., `endpoint_url`, `region_name`).

*(Argument names match the `S3PolicySource` constructor; use the simple form from the example if you don't need advanced tuning.)*

---

## Using with HotReloader

Any store can be connected to `HotReloader`:

```python
from rbacx import Guard
from rbacx import HotReloader
from rbacx.store import FilePolicySource, S3PolicySource
from rbacx.store.http_store import HTTPPolicySource

guard = Guard(policy={})

# Local file
file_src = FilePolicySource("policy.json")
HotReloader(guard, file_src, poll_interval=2.0).start()

# HTTP
http_src = HTTPPolicySource("https://example.com/rbac/policy.json")
HotReloader(guard, http_src, initial_load=True, poll_interval=5.0).start()

# S3
s3_src = S3PolicySource("s3://my-bucket/policies/rbac.json")
HotReloader(guard, s3_src, poll_interval=5.0).start()
```

It is recommended to begin with an explicit `check_and_reload()` when the process starts, and then either enable background polling with `start()` or call `check_and_reload()` at request boundaries (see `RbacxMiddleware`).

## HTTPPolicySource security parameters

All parameters are keyword-only. **RBACX 2.0.0 changes the default** of
`block_private_ips` from `False` to `True`; a trusted intranet source must
explicitly opt out. See the [migration guide](migration_1_to_2.md#critical-defaults-changed-in-200).

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `verify_ssl` | `bool` | `True` | Enable TLS certificate verification (`verify=` in `requests.get`). Set to `False` only in dev environments. |
| `timeout` | `float` | `5.0` | Request timeout in seconds. |
| `allow_redirects` | `bool` | `True` | Whether to follow HTTP redirects. Set to `False` to prevent open-redirect abuse. |
| `allowed_schemes` | `tuple[str, ...]` | `("http", "https")` | URL scheme whitelist. Raise `ValueError` at construction for any other scheme. Pass `("https",)` to enforce HTTPS-only. |
| `block_private_ips` | `bool` | `True` | When enabled, validate public IPs at the socket layer and prevent DNS rebinding; block redirects changing origin and ambient proxy use. |

```python
from rbacx.store import HTTPPolicySource

# HTTPS-only, strict TLS, no redirects, SSRF guard enabled
src = HTTPPolicySource(
    "https://policies.example.com/policy.json",
    allowed_schemes=("https",),
    verify_ssl=True,
    allow_redirects=False,
    block_private_ips=True,
    timeout=10.0,
)
```

> **SSRF protection:** the constructor checks numeric literals,
> while the protected socket connector checks **every** DNS answer immediately
> before making the connection and connects only to a validated address. Thus
> `localhost`, DNS names resolving to RFC1918/link-local/metadata addresses,
> IPv4-mapped loopback, and mixed public/private DNS answers are rejected.
> The socket connector supports both integer and byte-valued urllib3 socket
> options; this does not change validation or routing behavior.
> DNS answers are checked again on every new connection, including those
> created by same-origin redirects. This avoids a validation/connect DNS race.
>
> Redirects to another host, scheme or port fail; redirects within the original
> origin are permitted if `allow_redirects=True`. The protected session ignores
> environment proxy settings and `.netrc` credentials. With `block_private_ips=False`,
> requests keeps its legacy behavior, including the configured redirect policy.
>
> To fetch policies from an **internal** private network, explicitly opt out of
> `block_private_ips` and use a trusted origin, strict TLS and network-level
> egress restrictions. Network policy remains recommended even when SSRF protection
> is enabled: a socket-level guard cannot defend against every exotic routing,
> NAT64 or infrastructure-level destination rewrite.
