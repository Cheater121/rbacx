# Changelog

All notable changes to this project are documented here. RBACX follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) and the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.

## 2.0.0 — 2026-12-07

**A security-focused major version.** RBACX 2.0.0 makes malformed authorization
policies and failed security checks deny access instead of allowing an accidental
permit. Some applications that relied on permissive parsing or mutable policy
objects will need changes. See the [1.x → 2.0 migration guide](docs/migration_1_to_2.md)
before deployment.

### Breaking changes and security fixes

- **Validate policies before activating them.** `Guard` validates the policy at
  construction and replacement by default. An invalid initial policy raises
  `PolicyValidationError`; a rejected update sets `policy_state="INVALID"` and
  denies requests by default. Applications that intentionally need to retain
  the last good policy can explicitly opt into `on_invalid_policy="keep_last_valid"`.
  The empty `{}` bootstrap policy remains supported and denies all access.
- **Require explicit rule effects.** Every rule must declare `effect` as `permit`
  or `deny`. Missing or malformed effects can no longer implicitly authorize;
  malformed combining algorithms, resource selectors and condition operators
  fail closed across nested PolicySets and compiled evaluation.
- **Use strict type matching by default.** `Guard(policy)` now sets
  `strict_types=True`, rather than the 1.x lax default. Equality requires the
  same Python type (`True` is not `1`, `1` is not `1.0`); resource selectors do
  not stringify types, and time operators require aware `datetime` request
  attributes; timezone-qualified ISO literals in JSON policies still work.
  Existing applications can explicitly use `Guard(policy, strict_types=False)`
  for legacy type handling. The AI security-case gate follows the new default.
- **Deny authorization on detected policy-source failure by default.**
  `HotReloader(on_source_error="deny")` replaces the 1.x default
  `"keep_last_valid"`. Source I/O/network errors now mark the Guard `STALE`
  and immediately deny with `reason="stale_policy"`. Applications prioritizing
  availability can explicitly opt back into `"keep_last_valid"`; this risks
  using revoked permissions while upstream is unavailable. A detected source
  failure also blocks permits when the Guard was already `INVALID` with an
  explicitly configured invalid-policy fallback.
  `max_staleness=None` remains unchanged, so production remote-policy
  deployments should set a finite freshness limit to cover stopped polling.
  See the [migration guide](docs/migration_1_to_2.md#critical-defaults-changed-in-200).
- **Protect HTTP policy loading from SSRF by default.**
  `HTTPPolicySource(block_private_ips=True)` is now the default in 2.0.0,
  replacing the 1.x default of `False`. It blocks private/loopback/link-local
  IP destinations (including DNS-resolved hosts), prevents DNS rebinding by
  validating addresses at the socket, disallows ambient proxies and enforces
  same-origin redirects. **Existing intranet policy sources may fail to load.**
  Set `block_private_ips=False` explicitly **only** for trusted private
  endpoints with appropriate TLS and egress controls. See the
  [migration guide](docs/migration_1_to_2.md#critical-defaults-changed-in-200).
- **Close unsafe ABAC comparisons.** Equality/inequality involving missing or
  null operands no longer authorizes in **either** mode. Explicitly choosing
  lax typing does not restore unsafe missing-value comparisons.
- **Enforce obligations on error.** Exceptions in sync/async obligation checkers,
  invalid step-up/reauthentication values and erroneous conditional obligations
  no longer leave the request permitted. An unfulfilled requirement denies the
  request and can produce an authentication challenge.
- **Keep denied decisions free of executable obligations.** `Decision.obligations`
  is always empty on a final deny. An explicit deny rule can provide safe
  authentication metadata via `Decision.challenge`, but denial does not run
  registered obligation handlers or custom checkers. Update PEP integrations
  that previously inspected deny-side obligation lists.
- **Protect policy snapshots.** `Guard` holds defensive policy copies;
  mutating a dict supplied earlier or `guard.policy` no longer changes live
  decisions. Use `guard.set_policy()` to publish and invalidate a new revision.
- **Require explicit ASGI enforcement configuration.** The default
  `RbacxMiddleware(mode="enforce")` requires a callable `build_env` and rejects
  unsafe configurations at startup. Injection-only apps must explicitly choose
  `mode="inject"`; WebSocket scopes are not enforced by this HTTP middleware.
- **Make audit redaction fail safely.** Invalid redactions and serialization
  failures no longer leak the original request environment; list index growth
  is bounded. Validate log and audit-sink configuration during migration.
- **Enforce caveats on inherited local ReBAC relations.** Caveated
  object-to-object edges are checked before traversing a `TupleToUserset`.
  Inherited permissions without a satisfied caveat are denied.

### New security and reliability controls

- **Expose documented root subpackages consistently.** After a fresh
  `import rbacx`, `rbacx.adapters`, `rbacx.storage`, and
  `rbacx.obligations` are available as promised by `API_STABILITY.md`.
  The release test now verifies imports in an isolated Python process.

- **Secure local demo deployment settings.** Compose demo ports bind to loopback;
  the metrics stack requires an explicit Grafana admin password. The FastAPI AI
  demo hides the debug policy endpoint and denies role-less requests by default;
  generated policy updates require trusted `SecurityCase` checks.

- **Policy freshness:** `HotReloader(max_staleness=seconds)` optionally denies
  after an upstream policy has gone unconfirmed for too long, including if
  polling stops. Source outages and malformed updates are treated distinctly;
  the 2.0.0 source-error default is fail-closed (see above).
- **Observable reload health:** immutable `HotReloader.diagnostics` exposes
  safe counters, retry information and `ACTIVE` / `STALE` / `INVALID` states.
  An opt-in `PrometheusReloadCollector` provides corresponding metrics without
  exposing URLs, ETags, policy data or exception contents.
- **Safe local ReBAC traversal:** the graph checker uses a bounded `deque`
  traversal with deduplication, `max_fanout` and `max_queue` budgets; exhaustion
  rejects access rather than authorizing on a truncated search.
- **ReBAC decision-cache revocation:** cross-request caching with a relationship
  checker remains disabled by default. Applications with a strongly consistent
  shared ACL revision source can explicitly enable revision-scoped caching via
  `Guard(acl_revision=...)`; unavailable or changing revisions deny safely.
- **Opaque cache keys:** decision-cache keys contain HMAC-SHA256 digests, not
  plaintext subject/resource IDs or request attributes. Each `Guard` has a
  private key namespace. Cached values are **not** encrypted.
- **HTTP policy source SSRF implementation:** protected transport validates
  DNS addresses at socket connection time and pins the destination. An
  explicit `block_private_ips=False` preserves the old transport for trusted
  intranet sources; see the breaking default above.
- **Reliable hot reload:** HTTP ETag checks now poll the upstream source;
  rejected policy revisions do not advance accepted ETags. Synchronous file,
  S3 and HTTP I/O is offloaded for async reloads. Background worker shutdown
  avoids holding the reload lock while joining threads.
- **Safer Starlette and Django integration:** async Starlette guards prefer
  native asynchronous authorization (legacy sync calls are offloaded), and
  denial bodies do not expose internal policy reasons. Django async middleware
  uses supported coroutine markers across Python 3.10–3.13.

### AI policy authoring

- **Respect OpenAPI authentication metadata** for OpenAPI 3.x and Swagger 2.0,
  including operation overrides and anonymous alternatives; malformed
  declarations are rejected.
- **Reduce prompt-injection exposure:** only bounded, allowlisted OpenAPI data
  enters generation prompts. Untrusted tag/path text and caller context are
  treated as data, and unsafe inputs are rejected. This is not a guarantee of
  semantic correctness of an LLM-generated policy.
- **Optional semantic acceptance gate:** `security_cases` on
  `AIPolicy.from_schema()` and `refine_policy()` checks developer-specified
  permit/deny examples with `Guard`. Unsafe candidates raise
  `PolicySecurityError`; failed refinements cannot mutate the accepted policy.
- The `ai` extra includes all default structural-validation dependencies.

### Developer experience, testing and distribution

- **Decouple release publication from repeated optional-SDK installs.** A
  release reuses a completed successful full `main` CI run for its exact commit
  SHA and verifies all mandatory jobs. It rebuilds and smoke-tests the wheel
  without any optional integrations before publishing; the original strict
  four-version coverage and live integration checks remain required in CI.

- **Fix and test repository demos for 2.0.0.** Correct strict time comparisons,
  Litestar middleware registration and no-argument lifespan hooks, Django
  async coroutine marking (validated with asgiref across Python versions),
  OpenFGA relationship tuples and benchmark inputs. Add runnable regression
  tests and clarify source checkout requirements for example scripts.

- **Standardized license metadata:** project metadata declares SPDX `MIT` with
  a bundled `LICENSE` file (PEP 639). The release artifact audit now fails if
  wheel/sdist license metadata or the wheel license file is missing.

- Bundled JSON Schema now agrees with supported wildcard resource selectors,
  legacy `attributes` alias, named child policies and recursively nested
  PolicySets. Rule effects and actions remain required.
- Added property-based authorization tests, with Hypothesis shrinking, for
  compiled/interpreted equivalence, ABAC edge cases, PolicySets and ReBAC.
- Added required live integration checks for Redis, OpenFGA, SpiceDB and an
  S3-compatible test server, separate from ordinary service-free unit tests.
- Corrected OpenFGA `batch_check` parsing of the real REST `result` map (both
  sync and async), preserving correlation-ID ordering and fail-closed missing
  results. Clarified that independent Redis caches require non-overlapping
  prefixes to keep `clear()` isolated, and corrected the live test accordingly.
  Set an explicit pytest-asyncio fixture loop scope to avoid future drift.
- Aligned `HTTPAdapter.send` override annotations with Requests to restore
  Mypy checks, and explicitly typed the Litestar/Starlette ASGI response
  boundary. Added `setuptools` and `wheel` to the development dependencies
  needed by the no-build-isolation wheel artifact regression test; neither is
  required by the base RBACX runtime installation.
- Pinned Ruff to 0.6.7 across development installs and pre-commit so CI
  and local linting apply the same rules during the 2.0.0 release.
- Required CI across Python 3.10–3.13 includes Ruff, Mypy, no skipped/xfail
  tests, and 100% *measured* line/branch coverage. The 78 historically excluded
  `pragma: no cover` locations remain tracked and are not included in that
  metric; no new exclusions are allowed without review.
- Release archives exclude interpreter bytecode from both source and wheel
  distributions, including when tests have already produced `__pycache__`.
  AI prompt resources use explicit package-data patterns. Artifacts are checked
  for required runtime assets, correct metadata and safe archive paths. Wheel
  metadata checks accept both CRLF and LF header line endings, including on
  Windows. PyPI publication
  through GitHub Releases is now gated on CI and tag/package version agreement.
- Reconciled quickstarts and provider documentation with the actual
  `Guard`, OpenFGA and SpiceDB APIs. Added runnable examples and a CI audit
  for release versions, documentation links, anchors, Python syntax and
  imported symbols. Importing the optional SpiceDB provider without its
  extras now remains safe; constructing the checker reports the missing extra.
- Improved diagnostics, policy authoring guides, migration instructions and
  examples. Fixed non-deterministic concurrent-test assumptions without
  changing the production `Guard` behavior.

### Upgrade checklist

1. Run `rbacx validate` and `rbacx lint` against **every** deployed policy,
   including recursively nested PolicySets; explicitly add missing effects.
2. Test tenant isolation, ownership, reauthentication and deny challenges under
   the new fail-closed behavior; pay attention to missing/null ABAC attributes.
3. Replace in-place policy mutations with `set_policy()` and make ASGI
   injection-only middleware explicitly use `mode="inject"`.
4. Review **all three breaking defaults**: `Guard(strict_types=True)`,
   `HTTPPolicySource(block_private_ips=True)` and
   `HotReloader(on_source_error="deny")`. Existing intranet policy URLs require
   an explicit SSRF opt-out; detected source outages now deny immediately.
   `HotReloader(max_staleness=None)` is unchanged: set a finite freshness limit
   for remote policies. Review ReBAC ACL revisions and external-cache privacy.
5. Roll out with application-specific authorization regression tests and
   monitor deny rates and policy reload state. See the full
   [migration guide](docs/migration_1_to_2.md).

## 1.18.0 — 2026-04-12

**Added**

* **Executable obligation handlers** — `Guard.register_obligation_handler(type, handler)`
  lets callers register sync or async callbacks that are invoked automatically
  after a `permit` decision carrying the matching obligation type.

  ```python
  from rbacx.core.engine import ObligationNotMetError

  def check_mfa(decision, context):
      if not context.attrs.get("mfa"):
          raise ObligationNotMetError("MFA required", challenge="mfa")

  guard.register_obligation_handler("require_mfa", check_mfa)
  ```

  Key properties:

  * Handlers run only for `permit` decisions, in obligation order.
  * `ObligationNotMetError` flips the decision to `deny` with
    `reason="obligation_failed"`; the optional `challenge` attribute is
    propagated to `Decision.challenge`.
  * Any other exception is logged and also flips to `deny` (fail-closed).
  * The first failing handler short-circuits — subsequent handlers are skipped.
  * Conditional obligations (`condition` field) are respected — the handler is
    skipped when the condition evaluates to `False`.
  * Unregistered obligation types remain in `Decision.obligations` for manual
    handling (backward-compatible).
  * Registering a handler for an existing type replaces the previous one.

* **`rbacx.core.engine.ObligationNotMetError`** — new public exception
  raised by obligation handlers to signal that an obligation was not met.
  Accepts an optional `challenge` keyword argument.

## 1.17.0 — 2026-04-05

**Added**

* **SpiceDB native `batch_check`** — async mode now issues a single
  `BulkCheckPermissions` gRPC call instead of N sequential `CheckPermission`
  calls.  Results are reassembled in input order from `resp.pairs`.  On RPC
  error the entire batch returns `[False] * N` (fail-closed).  Sync mode
  retains the sequential fallback (no bulk endpoint on sync gRPC client).

* **OpenFGA `batch_check` empty-list guard** — `batch_check([])` now returns
  `[]` immediately without issuing any HTTP request.

* **`evaluate_batch_async` / `evaluate_batch_sync` `timeout` parameter** —
  optional wall-clock deadline in seconds for the entire batch.  When exceeded,
  `asyncio.TimeoutError` is raised.  Useful when individual checks call a slow
  ReBAC provider and you need a bound on total latency.

  ```python
  decisions = await guard.evaluate_batch_async(requests, timeout=2.0)
  ```

* **`rbacx_batch_size` metric** — `evaluate_batch_async` now calls
  `metrics.observe("rbacx_batch_size", N)` after each non-empty batch.
  Both `PrometheusMetrics` and `OpenTelemetryMetrics` expose a dedicated
  histogram for this metric.  Useful for capacity planning and TTL tuning.

* **`require_batch_access` FastAPI dependency** — evaluates multiple
  `(action, resource_type)` pairs in one `evaluate_batch_async` call and
  returns a `list[Decision]`.  Designed for UI-state endpoints that need
  to know which actions a user may perform at once.

  ```python
  from rbacx.adapters.fastapi import require_batch_access

  @app.get("/ui-state")
  async def ui_state(
      decisions=Depends(
          require_batch_access(guard,
              [("read", "doc"), ("write", "doc"), ("delete", "doc")],
              build_subject, timeout=2.0)
      )
  ):
      return {"can_read": decisions[0].allowed, "can_write": decisions[1].allowed}
  ```

## 1.16.2 — 2026-04-05

**Fixed**

* `examples/ai_fastapi_demo/app.py` — `PolicyGenerationError` (invalid JSON
  from LLM, network error, rate limit, etc.) was not caught inside
  `_generate_policy`, causing the Starlette lifespan to propagate the
  exception and kill the application on startup.  The call to
  `ai.from_schema()` is now wrapped in `try/except Exception`; any failure
  logs a `WARNING` and falls back to the built-in policy.

## 1.16.1 — 2026-04-05

**Added**

* `examples/ai_fastapi_demo/app.py` — new runnable demo showing how to wire
  FastAPI's auto-generated OpenAPI schema into `AIPolicy.from_schema()` at
  startup.  The LLM generates a matching rbacx policy automatically; a
  built-in fallback policy is used when no API key is configured.
* `docs/ai_policy_authoring.md` — new *Runnable demos* section at the bottom
  documenting both `examples/ai_demo/demo.py` and the new FastAPI demo.

## 1.16.0 — 2026-04-04

**Added**

* **Redis cache adapter** — `rbacx.core.redis_cache.RedisCache` implements
  `AbstractCache` on top of a `redis-py` client. Designed for multi-process
  and multi-host deployments where the in-memory `DefaultInMemoryCache` is not
  shared across workers.

  Install via the new extra:

  ```bash
  pip install "rbacx[cache-redis]"
  ```

  ```python
  import redis
  from rbacx import Guard
  from rbacx.core.redis_cache import RedisCache

  guard = Guard(
      policy,
      cache=RedisCache(redis.Redis(), prefix="rbacx:", default_ttl=300),
  )
  ```

  Key properties:

  * JSON serialisation (not pickle).
  * TTL precedence: explicit `ttl` → `default_ttl` → no expiry.
  * `clear()` uses `SCAN` + prefix glob — never `FLUSHDB`.
  * All Redis errors are swallowed and logged at `DEBUG`; a failure is treated
    as a cache miss, never as an authorisation error.
  * Compatible with `redis.Redis`, `redis.cluster.RedisCluster`, and any
    client exposing the same interface.

## 1.15.0 — 2026-04-04

**Added**

* **Django async support** for Django 4.1+ ASGI applications.

  Three new components in `rbacx.adapters.django`:

  * `AsyncRbacxDjangoMiddleware` — async middleware that injects a `Guard`
    onto each request as `request.rbacx_guard` without blocking the event
    loop.  Sets the `_is_coroutine` marker so Django's ASGI handler correctly
    awaits it.

  * `async_require_access(build_env, *, guard, add_headers, audit)` —
    async view decorator equivalent to `require_access` but for `async def`
    views.  Calls `Guard.evaluate_async` internally.

  * `AsyncTraceIdMiddleware` — async variant of `TraceIdMiddleware` that
    injects a trace/request-id into the logging context for the duration of
    the request.

  ```python
  # settings.py
  MIDDLEWARE = [
      "rbacx.adapters.django.trace.AsyncTraceIdMiddleware",
      "rbacx.adapters.django.middleware.AsyncRbacxDjangoMiddleware",
  ]

  # views.py
  from rbacx.adapters.django.decorators import async_require_access

  @async_require_access(build_env, add_headers=True)
  async def my_view(request):
      ...
  ```

  Sync counterparts (`RbacxDjangoMiddleware`, `require_access`,
  `TraceIdMiddleware`) are unchanged.

## 1.14.0 — 2026-04-04

**Added**

* **Role shorthand** — `"roles": ["admin", "editor"]` on any rule is syntactic
  sugar for a `hasAny` check on `subject.roles`.

  ```json
  {
    "id": "doc-read",
    "effect": "permit",
    "actions": ["read"],
    "resource": { "type": "doc" },
    "roles": ["admin", "editor"]
  }
  ```

  Equivalent to the previous verbose form:

  ```json
  "condition": { "hasAny": [{ "attr": "subject.roles" }, ["admin", "editor"]] }
  ```

  When both `roles` and `condition` are present they are combined with **AND**
  (both must pass).  If `condition` also references `subject.roles`, the result
  is the intersection — which may be narrower than intended.  The linter detects
  this case and emits `ROLES_CONDITION_OVERLAP`.

* **Lint check `ROLES_CONDITION_OVERLAP`** — emitted when a rule's `roles`
  shorthand and its `condition` both constrain `subject.roles`.  Non-blocking
  warning that recommends removing the redundant constraint.

## 1.13.0 — 2026-04-04

**Added**

* **Conditional obligations** — the `condition` field is now supported on
  individual obligation objects inside a rule's `obligations` list.

  When `condition` is present, the obligation is only enforced if the
  condition evaluates to `True` against the full evaluation environment
  (`subject`, `resource`, `action`, `context`).  All condition operators
  supported by rule conditions (`==`, `!=`, `hasAny`, `hasAll`, `before`,
  `after`, `rel`, …) are available.

  ```json
  {
    "type": "require_mfa",
    "on": "permit",
    "condition": {"==": [{"attr": "resource.attrs.sensitivity"}, "high"]}
  }
  ```

  **Fail-safe semantics:** if the condition raises `ConditionTypeError` or
  `ConditionDepthError`, the obligation is skipped (not enforced).  This
  prevents a broken condition from inadvertently blocking all access.

  Obligations without a `condition` field behave exactly as before
  (backward-compatible).

  The `condition` field was already present in the JSON Schema
  (`dsl/policy.schema.json`) but had no runtime effect — it is now
  fully implemented.

## 1.12.1 — 2026-04-04

**Fixed**

* `core/engine.py` — **thread-safety: race condition in `Guard.set_policy()`**.

  `set_policy()` updated three attributes (`policy`, `policy_etag`, `_compiled`)
  in separate statements without synchronisation.  In a multi-threaded process
  (e.g. gunicorn, Django) a concurrent `evaluate_sync()` call could observe the
  new policy dict paired with the old compiled function or stale etag, producing
  an inconsistent decision.

  The fix introduces a per-instance `threading.RLock` (`_policy_lock`) that is
  acquired for the entire duration of `set_policy()` and `_recompute_etag()`,
  guaranteeing that readers always see a consistent
  `(policy, policy_etag, _compiled)` triple.  `RLock` is used instead of `Lock`
  because `set_policy` calls `_recompute_etag` which also acquires the lock
  — re-entrancy prevents a deadlock.

  The read path (`_decide_async`) is intentionally **not** locked: Python's GIL
  guarantees atomic reference reads, and locking on every evaluation would
  negate the concurrency benefits of `evaluate_batch_async`.

## 1.12.0 — 2026-04-03

**Added**

* **Decision explanation / full trace** — `explain=True` parameter on all
  evaluation methods populates `Decision.trace: list[RuleTrace] | None`.

  `RuleTrace` fields:
  - `rule_id: str` — the rule's `id` as declared in the policy
  - `effect: str` — `"permit"` or `"deny"`
  - `matched: bool` — `True` when all checks passed; `False` when skipped
  - `skip_reason: str | None` — why the rule was skipped, or `None` when
    `matched=True`.  Possible values: `"action_mismatch"`,
    `"resource_mismatch"`, `"condition_mismatch"`,
    `"condition_type_mismatch"`, `"condition_depth_exceeded"`

  When `explain=False` (default) `Decision.trace` is `None` — zero
  allocation overhead on the hot path.

  All four evaluation methods accept `explain`:

  ```python
  d = guard.evaluate_sync(..., explain=True)
  d = await guard.evaluate_async(..., explain=True)
  decisions = guard.evaluate_batch_sync([...], explain=True)
  decisions = await guard.evaluate_batch_async([...], explain=True)
  ```

  `RuleTrace` is importable from the root package:

  ```python
  from rbacx import RuleTrace
  ```

  **Algorithm-specific behaviour:**
  - `deny-overrides`: trace includes every rule up to and including the
    first matching deny (loop breaks there); all-permit scans include
    the full rule list.
  - `permit-overrides`: trace up to and including the first matching
    permit.
  - `first-applicable`: trace up to and including the first match.
  - When no rule matches, all rules appear with `matched=False`.

## 1.11.0 — 2026-04-03

**Added**

* **Batch evaluation** — `Guard.evaluate_batch_async` and `Guard.evaluate_batch_sync`.

  Evaluates a sequence of `(Subject, Action, Resource, Context | None)` tuples
  in a single call and returns `list[Decision]` in the same order.  Requests
  run concurrently via `asyncio.gather`, so wall-clock time grows with the
  slowest individual request rather than the total count.

  ```python
  decisions = await guard.evaluate_batch_async([
      (subject, Action("read"),   resource, ctx),
      (subject, Action("write"),  resource, ctx),
      (subject, Action("delete"), resource, ctx),
  ])
  # -> list[Decision], one per tuple, order preserved
  ```

  All DI hooks (metrics, logger, obligation checker, role resolver, cache) are
  invoked per request, exactly as with `evaluate_async` / `evaluate_sync`.

  `evaluate_batch_sync` follows the same running-loop strategy as
  `evaluate_sync`: uses `asyncio.run()` directly when no loop is active, and
  delegates to the class-level `ThreadPoolExecutor` otherwise.

## 1.10.0 — 2026-04-02

**Added**

* `rbacx[ai]` — new optional extra: **AI Policy Authoring System**
  (`openai>=1.0`, `PyYAML>=6.0`).  Install with `pip install rbacx[ai]`.

* `AIPolicy` — main entry point for AI-assisted policy generation and
  authoring.  Accepts any OpenAI-compatible provider via `api_key`, `model`,
  and optional `base_url` (standard OpenAI, OpenRouter, Ollama, Azure, etc.).

* `AIPolicy.from_schema(schema, *, context, safe_mode, compile, explain, raw)`
  — generate a valid rbacx policy from an OpenAPI 3.x or 2.0 schema supplied
  as a file path (JSON or YAML), raw JSON string, or pre-loaded `dict`.

  Runs the `safe_mode=True` pipeline by default:
  generate → validate (JSON Schema) → retry with fix-prompt on failure →
  lint → optional compile → optional per-rule LLM explanation.

* `AIPolicy.refine_policy(feedback, *, policy, compile)` — iteratively refine
  a policy with natural-language feedback.  Maintains a **persistent
  conversation history** so the model accumulates context across calls.
  Accepts an optional `policy=` argument to reset the session to an explicit
  starting point without a prior `from_schema` call.

* `AIPolicy.explain_decision(policy, input)` — explain a specific access
  decision.  The allow/deny outcome is evaluated **deterministically** by a
  minimal `Guard` instance (no hallucination on the security-critical result);
  the LLM only generates the human-readable explanation of *why*.

* `PolicyResult` — frozen dataclass returned by `from_schema` and
  `refine_policy`.  Fields: `dsl`, `warnings`, `compiled`, `explanation`,
  `raw`.

* `DecisionExplanation` — frozen dataclass returned by `explain_decision`.
  Fields: `decision` (authoritative `Decision` from `Guard`), `human`
  (LLM-generated plain-English explanation).

* `SchemaParseError`, `ValidationRetryError`, `PolicyGenerationError` —
  typed exceptions for the AI authoring pipeline.

  * `ValidationRetryError` carries `.raw` (last LLM output) and
    `.validation_errors` (list of jsonschema error strings) for post-mortem
    debugging.
  * `PolicyGenerationError` carries `.cause` for the underlying exception.

* `RefinementSession` / `RefinementIteration` — internal stateful objects
  that track multi-turn refinement history (not part of the public API but
  accessible via `AIPolicy._session` for advanced use).

* `ai/_prompts/system.md` — embedded DSL specification and few-shot example
  (TaskManagerAPI → policy) used as the LLM system prompt.  Bundled in the
  package distribution; loaded via `importlib.resources` at import time.

* `docs/ai_policy_authoring.md` — full documentation for the AI module:
  installation, provider setup, all three public methods with examples,
  `safe_mode` pipeline diagram, `PolicyResult` field reference, and exception
  handling guide.

## 1.9.5 — 2026-03-28

**Fixed**

* `store/http_store.py` — **security: missing TLS verification and SSRF
  exposure in `HTTPPolicySource`** ([#security]).

  `HTTPPolicySource` made no attempt to validate the target URL and forwarded
  no security configuration to `requests.get`, leaving three attack surfaces
  open:

  1. **No SSL verification control.** `requests.get` was always called
     without a `verify` argument, so the underlying `requests` default applied
     (usually `True`, but easy to break with environment variables or session
     overrides).  There was no way for callers to explicitly enforce or
     disable certificate verification.

  2. **No SSRF protection.** Any URL could be supplied, including
     `http://169.254.169.254/...` (AWS EC2 metadata), `http://127.0.0.1/...`,
     or internal RFC-1918 addresses.  An attacker who can influence the
     configured policy URL could redirect the host process to internal
     endpoints.

  3. **No scheme whitelist.** Schemes such as `file://` or `ftp://` were
     accepted silently and passed to `requests`, leading to unexpected
     behaviour.

  **New constructor parameters (all keyword-only, fully backward-compatible):**

  | Parameter | Default | Description |
  |-----------|---------|-------------|
  | `verify_ssl` | `True` | Passed as `verify=` to `requests.get` |
  | `timeout` | `5.0` | Request timeout in seconds (was hard-coded) |
  | `allow_redirects` | `True` | Passed as `allow_redirects=` to `requests.get` |
  | `allowed_schemes` | `("http", "https")` | URL scheme whitelist; raise `ValueError` at construction for other schemes |
  | `block_private_ips` | `False` | When `True`, raise `ValueError` if the URL host is a numeric private/loopback/link-local IP (SSRF guard) |

  The `_validate_url` method and `_is_private_ip` helper are called once at
  construction time so invalid configurations are caught eagerly.  `timeout`
  is now an instance attribute instead of a magic literal in `load()`.

  **Hostname literals** (e.g. `"localhost"`) are intentionally **not** blocked
  by `block_private_ips` — DNS resolution at validation time introduces a
  TOCTOU race and is out of scope.  Use network-level controls or a custom
  `requests.Session` with hostname-aware resolvers for full hostname-based
  SSRF protection.

  Existing tests updated to accept `**_kwargs` in `fake_get` stubs.
  Regression tests added in
  `tests/unit/store/test_http_store_security.py` (54 test cases).

## 1.9.4 — 2026-03-28

**Fixed**

* `core/policy.py` — **security: DoS via unbounded recursion in condition
  evaluation** ([#security]).

  `eval_condition` is recursive: the `and`, `or`, and `not` operators each
  call `eval_condition` recursively on their sub-expressions.  There was no
  limit on nesting depth, so a policy containing a deeply nested condition
  tree (≥ ~499 levels on a default Python stack) caused a `RecursionError`
  that propagated out of `evaluate()` uncaught and crashed the interpreter
  thread.

  An attacker who controls the policy loaded from an external source
  (HTTP, S3, or any custom `PolicySource`) could exploit this for a
  denial-of-service by supplying a JSON document with thousands of nested
  `and`/`or`/`not` operators.

  **Fix** — two additions to `policy.py`:

  * `ConditionDepthError` — a new exception class, distinct from
    `ConditionTypeError`, raised when the nesting depth exceeds the limit.
  * `MAX_CONDITION_DEPTH = 50` — the enforced ceiling.  Real policies rarely
    exceed 5–10 levels; 50 is generous while remaining roughly 10× below the
    crash threshold.

  `eval_condition` now accepts an internal `_depth` counter (default `0`)
  incremented on every recursive call.  When `_depth > MAX_CONDITION_DEPTH`
  the function raises `ConditionDepthError` immediately, unwinding the stack
  cleanly without touching the Python recursion limit.

  `evaluate()` catches `ConditionDepthError` with a dedicated `except`
  clause (separate from the existing `ConditionTypeError` handler), logs a
  `WARNING`, and records `reason = "condition_depth_exceeded"` — the rule is
  treated as a non-match and evaluation continues with the next rule
  (fail-closed).

  Regression tests added in
  `tests/unit/core/test_condition_depth_guard.py` (22 test cases).

## 1.9.3 — 2026-03-28

**Fixed**

* `core/compiler.py` — **security: rule-bypass via cross-bucket elimination in
  the compiled fast-path** ([#security]).

  The compiled fast-path grouped rules into four resource-specificity buckets
  (0 = id-specific → 3 = wildcard) and evaluated **only the most specific
  non-empty bucket**, discarding all others.  This optimisation is incorrect for
  every combining algorithm when rules span multiple specificity levels:

  * **`deny-overrides`** (default): a deny rule in a broader bucket
    (e.g. `resource: {}`) was silently dropped when a permit rule existed in a
    more specific bucket, producing `permit` instead of `deny` — a direct
    security bypass.  Three concrete scenarios:

    | Deny bucket | Permit bucket | Result before fix |
    |-------------|---------------|-------------------|
    | 3 – wildcard `resource: {}` | 2 – type-only | `permit` ❌ |
    | 2 – type-only `{type:"doc"}` | 0 – id-specific | `permit` ❌ |
    | 1 – attrs `{attrs:{archived:true}}` | 0 – id-specific | `permit` ❌ |

  * **`permit-overrides`**: a permit rule in a broader bucket was dropped when a
    deny rule existed in a more specific bucket, producing `deny` instead of
    `permit`.

  * **`first-applicable`**: the `by_action` / `star_rules` split changed the
    declaration order that `first-applicable` semantics require, causing the
    wrong rule to fire first.

  The fix introduces `_select_rules()` with per-algorithm behaviour:

  * For `deny-overrides`, `permit-overrides`, and unknown algorithms: **all**
    matching resource-specificity buckets are merged in specificity order (0 → 3)
    and passed to the interpreter.  No rule can be silently dropped.
  * For `first-applicable`: the original policy rule list is walked in
    **declaration order**; rules are filtered by action/resource-type
    compatibility only.  The `by_action` split is deliberately bypassed.

  `Guard` uses the compiled path by default, so every production deployment with
  policies that mix deny and permit rules at different resource-specificity
  levels was affected.

  Regression tests added in
  `tests/unit/core/test_compiler_deny_overrides_cross_bucket.py`
  (18 test cases including 500 × randomised equivalence assertions).

## 1.9.2 — 2026-03-26

**Fixed**

* `core/engine.py` / `Guard._evaluate_core_async()`: when an obligation was not
  met the engine wrote ``raw["reason"] = "obligation_failed"`` directly into the
  dict that had been stored in the decision cache. On the next request with the
  same env (e.g. the user now satisfying MFA), the cached raw dict already
  carried ``reason="obligation_failed"``, so ``Decision.reason`` was wrong even
  though the decision was permitted. Fixed by introducing a local ``reason``
  variable that is updated instead; the cached object is never mutated.

## 1.9.1 — 2026-03-26

**Changed**

* `policy/loader.py` / `HotReloader.check_and_reload()`: the `ThreadPoolExecutor`
  used when `check_and_reload()` is called from inside a running event loop is now
  a class-level attribute (`HotReloader._executor`) created lazily on first use and
  reused across all subsequent calls. Previously a new one-thread pool was created
  and torn down on every invocation, mirroring the same inefficiency that was fixed
  in `Guard.evaluate_sync()` in 1.9.0.

**Fixed**

* `docs/policy_authoring.md`: the "Combine ABAC and ReBAC" example used two
  incorrect constructs that would silently deny at runtime:
  * `all:` operator replaced with `and:` — `all` is not a valid DSL operator.
  * `between` rewritten to use the correct two-element list syntax
    `[start_datetime, end_datetime]` instead of the non-existent
    `start:`/`end:` key form. The placeholder time strings (`"09:00"`) were
    also replaced with valid ISO-8601 datetimes.

* `pyproject.toml` / `.github/workflows/docs.yml`: pinned
  `mkdocstrings[python]<0.30` to prevent `griffe 1.x` from breaking the
  documentation build on GitHub Pages. The unpinned `<1` upper bound allowed
  `mkdocstrings-python 1.16+` to install, which requires `griffe>=1.0` and
  changes internal APIs in a way that breaks `mkdocs build --strict`.

## 1.9.0 — 2026-03-24

**Changed**

* `engine.py` / `Guard.evaluate_sync()`: the `ThreadPoolExecutor` used when
  `evaluate_sync()` is called from inside a running event loop is now a
  class-level attribute (`Guard._executor`) created lazily on first use and
  reused across all subsequent calls. Previously a new one-thread pool was
  created and torn down on every invocation, adding measurable overhead in
  sync-heavy workloads such as Django middleware.

* `engine.py` / `Guard.__init__()`: removed the block that manipulated the
  global asyncio event loop (`asyncio.get_event_loop()` /
  `asyncio.new_event_loop()` / `asyncio.set_event_loop()`). This side-effect
  was fragile and could interfere with async frameworks (e.g. Django
  `async_to_sync`). `evaluate_sync()` has always been safe to call without it,
  and the removal has no effect on behaviour.

## 1.8.1 — 2026-03-23

**Fixed**

* `compiler.py`: default combining algorithm was `permit-overrides` instead of `deny-overrides`,
  causing compiled and interpreted evaluation paths to return opposite decisions for policies
  that omit the `algorithm` key. Both paths now consistently default to `deny-overrides`
  (conservative / fail-closed). ([#bug] strict-types + compiler mismatch)

* `policy.py` / `match_resource()`: `strict_types=True` was silently ignored during resource
  matching because `__strict_types__` was read from the nested `resource` sub-dict instead of
  the top-level `env` dict where the engine places it. Resource type, id, and attribute
  comparisons now correctly apply strict (no-coercion) semantics when `Guard(strict_types=True)`
  is used. `match_resource()` gains a keyword-only `strict: bool = False` parameter; existing
  callers without the argument are unaffected.

## 1.8.0 — 2025-10-24

**Highlights**
First-class **ReBAC** support: a new `rel` policy condition, a pluggable `RelationshipChecker` port, a built-in local graph, and optional **OpenFGA**/**SpiceDB** providers. Unified sync/async execution, **fail-closed** semantics for `rel`, a `standard_userset` helper for common viewer/editor/owner patterns, fresh docs, and runnable examples.

**Added**

* Core / Ports:

  * `RelationshipChecker` (sync/async) for relationship-based checks.
  * `relationship_checker` kw-only parameter in `Guard.__init__(...)`.
* Policy DSL:

  * `rel` condition (`{"rel":"viewer"}` or extended object with `relation/subject/resource/ctx`).
* ReBAC modules:

  * `rbacx.rebac` namespace with:

    * **Local**: `InMemoryRelationshipStore`, `LocalRelationshipChecker`, caveats (conditional tuples).
    * **Helpers**: `standard_userset(...)` for viewer/editor/owner (+parent, +group grants).
    * **OpenFGA**: `OpenFGAChecker` (+ extra `rbacx[rebac-openfga]`).
    * **SpiceDB/Authzed**: `SpiceDBChecker` (+ extra `rbacx[rebac-spicedb]`).
* Batch evaluations:

  * `checker.batch_check(...)` across local/OpenFGA/SpiceDB backends.
* Documentation:

  * New **ReBAC** section (`docs/rebac/*`), provider pages, updated **Highlights**, **Architecture**, **Policy authoring**.
  * `mkdocs.yml` navigation updated with a **ReBAC** group.
* Examples:

  * `examples/rebac/*` (local graph + helper).

**Changed**

* Evaluation:

  * Relationship lookups are memoized within a single decision; compatible with the optional external cache.
* Policy tooling:

  * Schema/linter updated to accept `rel`; clearer errors for unknown operators / type mismatches.
* Integrations:

  * OpenFGA/SpiceDB checkers aligned on timeouts, error surfacing, and per-check context forwarding.

**Fixed**

* None

**Deprecated**

* None.

**Removed**

* None.

**Migration notes**

* No breaking changes; existing RBAC/ABAC policies continue to work unchanged.
* To enable ReBAC:

  * Install extras as needed: `pip install "rbacx[rebac-openfga]"` or `pip install "rbacx[rebac-spicedb]"`.
  * Pass `relationship_checker=...` into `Guard(...)`.
  * `rel` evaluates **false** unless a checker is configured (fail-closed).
* If you maintain a custom docs site, rebuild to include the new ReBAC pages and API modules; update `mkdocs.yml` navigation accordingly.


## 1.7.1 — 2025-10-06

**Highlights**
Project codebase migrated to **Python 3.10+ syntax** (PEP 585/604) with **no behavior changes**. Strict mypy settings now pass across adapters and core.

**Added**

* CLI: consistent exit codes and JSON/text output retained while migrating to modern typing (`dict[str, Any]`, `X | None`).

**Changed**

* Codebase style: replaced `typing.Dict/List/Tuple/Optional/Union` with built-ins and `|`.
* Dataclasses: `slots=True` where applicable to reduce memory overhead (`Subject`, `Resource`, `Action`, `Context`).
* Engine: safer event-loop bootstrap on Python 3.12+ during `Guard.__init__` (helps legacy tests).
* Decision logging: clarified redaction/smart-sampling behavior; size-limit applied **after** redactions.
* DSL / loaders:

  * YAML/JSON parser uses modern annotations; error messages unchanged.
  * File/HTTP/S3 policy sources: minor refactors, no API changes; ETag/version/checksum logic unchanged.
* Metrics adapters (Prometheus / OpenTelemetry): unified metric names kept; typed and hardened against missing SDKs.
* CI: test matrix updated for **Python 3.13** availability.

**Fixed**

* Codestyle.

**Deprecated**

* None.

**Removed**

* None.

**Migration notes**

* Requires **Python 3.10+** to run (source now uses PEP 585/604).
* No public API changes.


## 1.7.0 — 2025-10-05

**Highlights**
Optional **strict types mode** for the engine and policy evaluation. Disables implicit coercions when enabled; default behavior remains lax.

**Added**

* `Guard(..., strict_types: bool = False)` — opt-in strict typing for evaluations.
  When `True`, the engine injects `__strict_types__=true` into the env and applies strict semantics (see below).
* Policy strict semantics:

  * `resource.type`, `resource.id`, `resource.attrs` — exact value **and** type (no `str(...)` coercions).
  * Time operators (`before`, `after`, `between`) require timezone-aware `datetime`.
* Documentation:

  * New **Concepts → Types** page describing lax vs. strict semantics.
  * One-line pointers in `time_operators.md`, `caching.md`, `policy_authoring.md`.
  * Constructor snippet in `adapters.md`.
* Tests:

  * `tests/unit/core/test_engine_strict_mode.py`
  * `tests/unit/core/test_policy_strict_points.py`

**Changed**

* Lax mode (default) is unchanged and remains the out-of-the-box behavior.
* Caching:

  * Lax mode — cache keys unchanged.
  * Strict mode — separate keys (env includes `__strict_types__`) to isolate results by mode.

**Fixed**

* Prevented cache misses in lax mode by **not** injecting `__strict_types__` unless strict mode is enabled.


## 1.6.0 — 2025-10-02

**Highlights**
Optional schema validation for HTTP policy source without breaking existing behavior.

**Added**

* `HTTPPolicySource(..., validate_schema: bool = False)` — when enabled, the store validates the parsed policy during `load()`. Validation runs on both the JSON fast-path and the text-based parsing path. Default remains `False` to avoid pulling validation dependencies unless explicitly requested.

**Changed**

* No breaking API changes. Existing HTTP ETag/`If-None-Match` handling and `304 Not Modified` behavior are unchanged.

**Fixed**

* N/A


## 1.5.0 — 2025-10-02
### Highlights

* **DSL JSON Schema tightened.** Clarified `Condition` operators’ tuple/array arity and numeric/string/container expression refs to remove metaschema ambiguity and improve editor/CI validation.
* **CLI expanded.** Alongside `lint`, you now have `validate` (schema check) and `check` (validate → lint). Consistent exit codes, JSON/text output, and a strict mode for CI.

### Added

* **`rbacx validate`** — validates a policy or each entry of a policy set against the official JSON Schema.
* **`rbacx check`** — runs schema validation first, then lints the same parsed document (single read from file/STDIN).
* **`--format {json,text}`** for `lint`, `validate`, `check` (default: `json`).
* **`--strict`** for `lint` and `check`: non-zero exit (`3`) when lint issues are found.
* **Policy set support** across commands via `--policyset`.
* **Better STDIN/file handling**: `check` parses input once and reuses it for both phases.

### Changed

* **Exit codes standardized** (used by `main()` and subcommands):

  * `0` OK, `2` usage error, `3` lint issues (only with `--strict`),
    `4` I/O, `5` environment/optional dependency missing, `6` schema errors.
* **Human-readable text output** includes `policy_index` for policy sets and concise messages.

### Fixed

* Schema ambiguities that previously produced confusing metaschema errors are resolved; `validate` now reports precise operator/arity problems.

### Notes

* **Optional dependencies:**

  * `validate` requires `jsonschema`; if missing, exits with code `5` and a clear message.
  * YAML policies are supported when `PyYAML` is installed; related tests/usage are skipped gracefully if not present.
* **Backwards compatibility:** existing `rbacx lint` behavior is preserved unless `--strict` is used. No breaking API changes.


## 1.4.0 - 2025-10-02

### Added

* **Decision logger: opt-in safe redactions.**
  When `use_default_redactions=True` **and** `redactions` is not provided, the logger applies a conservative set of redactions (PII/secrets masked via the `enforcer`). Backwards compatibility is preserved — by default nothing is redacted.

* **Decision logger: smart sampling (opt-in).**
  Category-aware sampling can be enabled with `smart_sampling=True`. Per-category probabilities are configurable via `category_sampling_rates` (e.g., `{"deny": 1.0, "permit_with_obligations": 1.0, "permit": 0.05}`). By default smart sampling is disabled and behavior mirrors prior releases.

* **Decision logger: env size limit (opt-in).**
  `max_env_bytes` bounds the serialized size of the (already redacted) `env`. If exceeded, the logger emits a compact placeholder `{"_truncated": true, "size_bytes": N}` instead of the full payload. Disabled by default.

* **Unit tests** for the above behavior:

  * Redactions opt-in precedence rules
  * Smart sampling categories and overrides
  * Truncation logic and serialization-error fallback

### Changed

* **None.** Default behavior is unchanged:

  * No redactions unless explicitly configured.
  * No smart sampling unless explicitly enabled.
  * No size limit unless explicitly set.

### Deprecated

* **None.**

### Removed

* **None.**

### Fixed

* **Debug message parity.**
  The logger keeps the legacy debug message on redaction errors:
  `"DecisionLogger: failed to apply redactions"` — ensuring existing tests and log parsers remain compatible.

### Security

* The opt-in default redactions align with common security guidance by minimizing sensitive data in logs (PII/secrets masked), without altering behavior for existing deployments.

### Upgrade notes

No action required for existing users.

To enable the new functionality:

```python
from rbacx.logging.decision_logger import DecisionLogger

# 1) Enable safe-by-default redactions (only when redactions are not provided)
audit = DecisionLogger(use_default_redactions=True, as_json=True)

# 2) Enable smart sampling with category-specific rates
audit = DecisionLogger(
    smart_sampling=True,
    sample_rate=0.05,  # fallback for categories not listed below
    category_sampling_rates={
        "deny": 1.0,
        "permit_with_obligations": 1.0,
        "permit": 0.05,
    },
    as_json=True,
)

# 3) Bound the size of logged env AFTER redactions
audit = DecisionLogger(
    use_default_redactions=True,
    max_env_bytes=64 * 1024,  # 64 KiB
    as_json=True,
)
```

All features are **opt-in** and maintain full backward compatibility with previous releases.


## 1.3.0 - 2025-09-28

### Added

* **Optional decision caching** in the core engine. Can be enabled per `Guard` instance.
* **Pluggable cache interface** via `AbstractCache` to support custom backends.
* **In-memory LRU+TTL cache** as a simple single-process default (`DefaultInMemoryCache`).
* **Configurable TTL** for cached decisions via the `cache_ttl` parameter on `Guard`.
* **Manual cache purge** through `Guard.clear_cache()`.
* **Automatic invalidation** of cached decisions on policy updates.
* **Documentation**: new page “Decision Caching”.

### Changed

* `Guard` constructor accepts new optional parameters: `cache` and `cache_ttl`.
  **No behavior change by default** — caching remains disabled unless explicitly configured.

### Deprecated

* None.

### Removed

* None.

### Fixed

* N/A.

### Security

* Guidance added in docs to avoid placing sensitive data in cache keys/metadata and to prefer short TTLs for authorization workloads.

**Upgrade notes:** No action required. Existing integrations continue to work as-is. To use the new feature:

```python
from rbacx import Guard
from rbacx.core.cache import DefaultInMemoryCache

guard = Guard(policy, cache=DefaultInMemoryCache(), cache_ttl=300)
# … later:
guard.clear_cache()
```


## 1.2.0 - 2025-09-25

### Summary

Expanded **obligations** support across the core engine: `BasicObligationChecker` now enforces common industry flows (MFA, step-up, consent, ToS, CAPTCHA, re-auth freshness, age verification, and explicit HTTP challenges) with **fail-closed** semantics and machine-readable `challenge` hints.

### Added

* `BasicObligationChecker`: support for new obligation `type`s:

  * `require_mfa` → `challenge="mfa"`
  * `require_level` (`attrs.min`) → `challenge="step_up"`
  * `http_challenge` (`attrs.scheme` = `Basic|Bearer|Digest`) → `challenge="http_basic|http_bearer|http_digest"`; unknown → `http_auth`
  * `require_consent` (optional `attrs.key`) → `challenge="consent"`
  * `require_terms_accept` → `challenge="tos"`
  * `require_captcha` → `challenge="captcha"`
  * `require_reauth` (`attrs.max_age` vs `context.reauth_age_seconds`) → `challenge="reauth"`
  * `require_age_verified` → `challenge="age_verification"`
* Obligations can target specific effects via `on: "permit" | "deny"`; `deny` obligations can surface a `challenge` even when the effect is already `deny`.
* Documentation page: `docs/obligations.md` (coverage of built-ins, effect targeting, extension guide).
* Unit tests for all new branches, including parsing edge-cases and `on` filtering.

### Changed

* `BasicObligationChecker` now **prefers** legacy string `decision` (`"permit"|"deny"`) when present; otherwise falls back to `effect/allowed`.
* Numeric parsing for `require_level.min` and `require_reauth.max_age` is hardened (invalid values default to `0`).

### Deprecated

* None.

### Removed

* None.

### Fixed

* Challenges on `deny` paths are now emitted correctly when obligations specify `on: "deny"` (e.g., `http_challenge`).

### Security

* Stricter fail-closed behavior for non-permit decisions without obligations (no silent passes).

### Migration notes

* No breaking changes. Existing policies continue to work.
* To enable new flows, add corresponding obligations to rules/policies (see `docs/obligations.md`).
* If you rely on `WWW-Authenticate` challenges, use `http_challenge` with an appropriate `scheme`.


## 1.1.0 – 2025-09-25

### Summary

Adapters were **unified and hardened** around a single decision surface (`Guard.evaluate_async` / `evaluate_sync`) and consistent “deny” behavior. Many adapters now **defer optional framework imports** so the whole package can be imported without those frameworks installed. Diagnostic headers are standardized (`X-RBACX-Reason`, `X-RBACX-Rule`, `X-RBACX-Policy`), while response bodies on deny are intentionally **generic** (“Forbidden”) to avoid leaking policy details.

### Added

* `adapters/_common.py`: new helper types (e.g. `EnvBuilder`) shared across adapter code.
* **ASGI middleware (`adapters/asgi.py`)**: unified JSON responder (`_send_json`) that sets `content-type` and `content-length`, and supports extra headers (bytes, lower-cased) for diagnostics.
* **ASGI logging (`adapters/asgi_logging.py`)**:

  * First-match `traceparent` support: if present, use it as request id; otherwise generate one.
  * Response header emission uses proper **tuple-of-bytes** per ASGI.
* **Django trace middleware (`adapters/django/trace.py`)**:

  * Honors `request.headers` (if available) and accepts W3C `traceparent`, falling back to `X-Request-ID`.
  * Always sets `X-Request-ID` on the response.
* **Litestar middleware (`adapters/litestar.py`)**:

  * Supports both `ASGIMiddleware` (≥2.15) and legacy `AbstractMiddleware`.
  * Adds `handle(...)` delegating to `_dispatch(...)`.
  * Non-HTTP scopes pass through; errors reading `scope['type']` are handled gracefully (debug-logged).

### Changed

* **Optional dependency boundaries** across adapters: modules remain importable even if a given framework (FastAPI, Starlette, Django, DRF, Flask, Litestar) isn’t installed. Errors are raised only when a feature is actually used.
* **FastAPI (`adapters/fastapi.py`)**:

  * Now always uses `guard.evaluate_async(...)` to decide.
  * On deny: body is a **generic** `"Forbidden"`, diagnostics via `X-RBACX-*` headers (when enabled).
* **Starlette (`adapters/starlette.py`)**:

  * Unified decorator logic; async and sync handlers are normalized to a single async path.
  * If a custom deny object isn’t ASGI-callable, it’s coerced into a proper `JSONResponse` with a generic body.
* **Flask (`adapters/flask.py`)**:

  * Adapter is explicitly **sync** and calls `guard.evaluate_sync(...)`.
  * On deny: returns `({"detail":"Forbidden"}, 403, headers)`; diagnostic headers follow the `X-RBACX-*` convention.
* **Django decorators (`adapters/django/decorators.py`)**:

  * Optional imports (module stays importable without Django).
  * On deny: `HttpResponseForbidden("Forbidden")`; optional `X-RBACX-*` headers when enabled.
* **Django middleware (`adapters/django/middleware.py`)**:

  * Optional import of `settings`; attaches the resolved guard to `request.rbacx_guard` for downstream consumers.
* **DRF (`adapters/drf.py`)**:

  * `BasePermission` usage guarded by optional import.
  * Permission class stashes headers onto `request` for the exception handler; the handler injects them into the DRF `Response`.
* **Litestar guard (`adapters/litestar_guard.py`)**:

  * Optional imports; guard raises `PermissionDeniedException(detail="Forbidden", headers=...)`.
  * Headers only included when `add_headers=True` and the corresponding decision fields are present.

### Removed

* `adapters/flask_guard.py` – functionality consolidated into the main Flask adapter (`adapters/flask.py`).

### Fixed

* ASGI response header shape in logging middleware: uses **tuples of bytes** per ASGI spec.
* A number of edge paths across adapters now return consistent status codes and headers, avoiding framework-specific leaks.

### Security

* Deny responses across web adapters now use **generic bodies** to avoid disclosing decision reasons in JSON payloads. If needed, diagnostics are available via headers that can be toggled on per deployment policy.

### Migration notes (from 1.0.0 → 1.1.0)

* **Flask users**

  * Replace any imports/usages of `adapters/flask_guard.py` with the unified `adapters/flask.py` decorator. Behavior is equivalent but deny bodies are now generic (`{"detail":"Forbidden"}`) and diagnostic details, if desired, come via `X-RBACX-*` headers.
* **FastAPI users**

  * If you relied on deny payloads containing a `reason` object, note that the detail is now **“Forbidden”**. Migrate any logic that parsed the body to instead read diagnostic headers (`X-RBACX-Reason`, `X-RBACX-Rule`, `X-RBACX-Policy`) when `add_headers=True` is configured for the dependency.
* **Starlette users**

  * If you returned custom non-ASGI deny objects from guards, they will be auto-coerced into a `JSONResponse`. Ensure any client code expecting a specific payload updates accordingly (deny body is generic; use headers for diagnostics).
* **Django / DRF users**

  * Behavior on deny is unchanged in status but payloads are standardized and headers are the supported channel for diagnostics. For DRF exception handling, keep using the provided `rbacx_exception_handler` so headers stashed by the permission class are copied onto the `Response`.
* **Litestar users**

  * Middleware now supports both modern and legacy bases. If you previously subclassed the adapter or depended on `__call__` only, prefer calling `handle(...)` for ASGI mode; both entry points are present.
  * The guard dependency raises `PermissionDeniedException(detail="Forbidden", headers=...)` with diagnostics only when enabled. Adjust any tests that asserted body-level reasons.
* **General**

  * If you previously parsed deny **bodies** for reasons or rule ids, migrate to **headers** (`X-RBACX-Reason`, `X-RBACX-Rule`, `X-RBACX-Policy`). This change is intentional to reduce information leakage by default.
  * Some internal type imports moved to `adapters/_common.py`. If you referenced internal types directly, update imports accordingly.


## 1.0.0 - 2025-09-21
### Summary
First **stable** release. **No public API changes** compared to `0.9.0`.
Public root imports from `rbacx` are now covered by explicit stability guarantees.
Test coverage has reached **100%**.

### Added
- `DEPRECATION.md` – deprecation policy: removal **after two minor releases or six months** (whichever is later).
- `API_STABILITY.md` – guarantees for stable **root-level imports** starting from `1.x`.
- This changelog entry.

### Changed
- `pyproject.toml`: version bumped to **1.0.0** and classified as **Production/Stable**.

### Deprecated
- None.

### Removed
- None.

### Fixed
- N/A.

### Security
- N/A.

### Migration notes
No action required when upgrading from `0.9.0`. The public API and import paths remain unchanged.


## 0.9.0 — 2025-09-21

### Added

* **Obligations Enforcer** (`rbacx.obligations.enforcer`):

  * New `in_place: bool = False` flag in `apply_obligations(payload, obligations, *, in_place=False)`.
  * By default, the function returns a **deep-copied** payload (no side effects on the original). With `in_place=True`, it mutates the input payload.

* **Decision Logger** (`rbacx.logging.decision_logger`):

  * New `redact_in_place: bool = False` option.
  * Passed through to the enforcer to control whether the `env` is redacted on a copy (default) or **in place**.

### Changed

* **Safe-by-default redaction.**
  The enforcer now uses **deep copy** by default, preventing accidental mutation of application data during masking/redaction.
* The Decision Logger always emits a redacted `env`; behavior is unchanged functionally, but you can now opt into in-place redaction via `redact_in_place=True`.

### Performance

* For large environments or high-throughput pipelines, enable `in_place=True` / `redact_in_place=True` to avoid deep copies and reduce allocations.

### Security

* Copy-by-default reduces the risk of unintended data leakage or side effects when the same structures are reused elsewhere.
* If you need to sanitize sensitive data **before further in-process use**, switch to the explicit **in-place** mode.

### Migration

* If your code **relied on implicit in-place mutation**, enable it explicitly:

  ```python
  from rbacx.obligations.enforcer import apply_obligations

  # In-place redaction
  payload = apply_obligations(payload, obligations, in_place=True)
  ```

  ```python
  from rbacx.logging.decision_logger import DecisionLogger

  # Logger that redacts env in place
  logger = DecisionLogger(redactions=[...], redact_in_place=True)
  ```

### Compatibility

* **Potentially breaking only** for consumers that depended on prior in-place mutation. Set the flags above to restore the previous semantics.


## 0.8.2 — 2025-09-20

### Changed

* Removed unused `type: ignore` annotations across the codebase.
* Replaced all broad `except Exception: pass` with `logger.debug(..., exc_info=True)` for proper diagnostics.

### Tests

* Added/extended adapter branch coverage (ASGI, Django, FastAPI, Flask, Litestar).

### Compatibility

* **No breaking changes.** Public API and behavior remain unchanged.

## 0.8.1 — 2025-09-18

### Fixed

* **HTTP policy source:** on `304 Not Modified` returns the previously cached policy (no accidental empty policy reloads).

### Improved

* **S3 checksums:** correct algorithm labels (e.g., `crc32` is reported as `crc32`), plus support for `crc64nvme`.
  Unified marker format: `ck:<algo>:<value>`.
* **Change markers:** consistent prefixes across strategies:

  * ETag → `etag:<value>`
  * VersionId → `vid:<value>`
  * Checksum → `ck:<algo>:<value>`
    (fallback to `etag:<…>` when data is unavailable)
* **Response headers:** Starlette now emits the canonical header **`X-RBACX-Reason`** (aligned with FastAPI/Flask).

> No breaking changes. Default `add_headers=False` remains unchanged.


## 0.8.0 - 2025-09-18

### Added

* **YAML policy support** across all built-in sources:

  * `FilePolicySource` detects `.yaml` / `.yml` automatically.
  * `HTTPPolicySource` detects YAML via `Content-Type` (e.g., `application/yaml`, `application/x-yaml`, `text/yaml`) or URL suffix.
  * `S3PolicySource` detects YAML via object key suffix.
* **CLI** now accepts YAML files for `rbacx lint --policy ...`.
* **Optional dependency**: `rbacx[yaml]` (uses `PyYAML>=6.0`) for YAML parsing.

### Changed

* **Docs & examples** updated with YAML usage (Quickstart, API notes, policy authoring) and two YAML sample policies (`examples/policies/ok_policy.yaml`, `examples/policies/bad_policy.yaml`).
* `HTTPPolicySource` made more robust and backwards compatible:

  * Prefer `response.json()` for non-YAML content (keeps existing tests/mocks working).
  * Fallback to text/content parsing; case-insensitive headers (captures `ETag` regardless of header casing).

### Security

* YAML is parsed with `yaml.safe_load` to avoid executing arbitrary constructors.

### Tests

* Added comprehensive tests for YAML flows and S3/HTTP sources, including negative cases and optional-dependency skips for CI.

### Migration notes

* To use YAML policies, install the extra:

  ```bash
  pip install "rbacx[yaml]"
  ```
* No HTTP contracts or JSON Schema changed; YAML policies are validated against the same schema as JSON.


## 0.7.0 — 2025-09-17

*“Async-first core, zero new deps, full sync compatibility.”*

### Added
- **Async evaluation core** in `Guard`:
  - `evaluate_async(...)` and `is_allowed_async(...)` for ASGI frameworks.
  - CPU-bound policy evaluation (`policy` / `policyset` / compiled fn) is offloaded via `asyncio.to_thread(...)` to keep the event loop responsive.
- **Optional async DI ports** (Variant A typing):
  - `DecisionLogSink.log`, `MetricsSink.inc/observe`, `RoleResolver.expand`, `ObligationChecker.check`, and `PolicySource.load/etag` now accept **sync or async** implementations (`T | Awaitable[T]`).
- **Async-aware reloader**:
  - `HotReloader.check_and_reload_async(...)` (single source of truth).
  - The sync method `check_and_reload(...)` bridges safely from sync code and from within a running event loop.
- **New tests** covering async DI, thread offload, obligation auto-deny, reloader suppression/backoff, and sync-wrapper-in-event-loop scenarios.

### Changed
- **Single source of truth**: both sync and async paths delegate to one async core in `Guard` and `HotReloader`, removing duplication.
- **Non-blocking behavior**:
  - In async contexts, heavy/CPU work is offloaded with `to_thread`; sync wrappers run the core in a helper thread if a loop is already running.
  - Obligation checks, metrics, and logging are **conditionally awaited** when async; otherwise called as-is.
- **Ports typing** (`rbacx.core.ports`):
  - Protocols widened to `T | Awaitable[T]` for DI points listed above (no runtime dependency added).
- **Docs**:
  - `policy_loading.md`: added “Sync vs Async usage” and clarified that `PolicySource` may be sync **or** async.
  - `policy_stores.md`: updated protocol snippet to the new union types.
  - `highlights.md`: noted async support in `Guard`/`HotReloader` and sync/async-friendly ports.

### Fixed
- **Python 3.12 event-loop compatibility**: legacy `get_event_loop().run_until_complete(...)` flows no longer error—`Guard` gently ensures a current loop when needed.
- **Obligations**: unfulfilled obligations now consistently switch effect to `deny` with `reason="obligation_failed"` and propagate `challenge`.

### Performance & Reliability
- Reduced event-loop blocking under ASGI due to thread offloading.
- Reloader avoids holding locks across awaits and continues to apply exponential backoff + jitter after errors.

### Compatibility
- **No breaking changes.** Existing **sync** adapters, sources, and sinks continue to work unchanged.
- **Type-safety note**: if your own code declared **stricter** custom Protocols for ports, update them to the new `T | Awaitable[T]` shape to match the official interfaces.


## 0.6.0 — 2025-09-17

### Added
- **Metrics adapters:** optional `observe(name, value, labels=None)` skeletons in both `PrometheusMetrics` and `OpenTelemetryMetrics`. Guard will call `observe` *iff* the adapter exposes it. No SDK → safe no-op.
- **Policy schema:** support `algorithm: "first-applicable"` in `policy.schema.json`.
- **Package root imports:** convenient re-exports — `from rbacx import Guard, Subject, Action, Resource, Context, HotReloader, load_policy`.

### Changed
- **Guard behavior — obligations:** when a policy returns *permit* but an obligation is **not** fulfilled, Guard now **denies** the request and sets `reason="obligation_failed"` (challenge is preserved if present). **BREAKING** for callers that previously treated unfulfilled obligations as “permit + challenge”.
- **Metrics naming unified:**
  - Counter → `rbacx_decisions_total{decision=...}`
  - Latency histogram → `rbacx_decision_seconds`
  Names follow Prometheus conventions (`_total`, include base unit in name), OTel uses `unit="s"` while keeping `_seconds` for Prometheus interoperability. **Update dashboards/alerts accordingly.**
- **README — Decision schema:** clarified fields: `decision`, bounded `reason` set, `rule_id` **and** `last_rule_id`, optional `policy_id` (for policy sets).
- **Docs — Policy format:** examples standardized on `actions` + `resource { type, attrs }` (removed legacy `target` example).
- **Docs — Audit mode:** clarified that when a listed field is missing, enforcer still writes it in the logged `env` with a placeholder (masked or `[REDACTED]`) before logging.

### Deprecated
- _None._ (Previously deprecated APIs removed below.)

### Removed
- **Deprecated loaders/managers:**
  - `rbacx.store.manager.PolicyManager` (module now raises a clear `ImportError` with the migration hint).
  - `rbacx.policy.loader.ReloadingPolicyManager`.
  Use `rbacx.policy.loader.HotReloader` instead.

### Fixed / Tooling
- **mypy:** explicit attribute types for metrics adapters (`_counter`, `_hist`) to resolve “Cannot determine type” errors.
- **Tests:**
  - New unit tests for metrics `observe(...)` (SDK present vs. absent).
  - Updated tests to `HotReloader` and to the new Guard obligation behavior.
  - Metrics adapter tests updated to the unified names.

### Documentation
- **New page:** *Custom PolicySource (minimal)* — in-memory example + checklist/best practices; added to MkDocs navigation under **Policy** (right after “Policy loading (hot reload)”).
- **README / guides** updated to use simplified imports: `from rbacx import Guard, ...`.

---

## Migration guide

**Obligations auto-deny (BREAKING):**
- If your application relied on “permit with unmet obligations”, expect **deny** now (with `reason="obligation_failed"`).
- Ensure your obligation checker returns `ok=True` only when obligations are truly satisfied; clients should continue to honor any `challenge` provided.

**Metrics:**
- Update dashboards/alerts to the new names:
  - `rbacx_decisions_total{decision=...}`
  - `rbacx_decision_seconds`
  Naming follows Prometheus best practices; OTel keeps `unit="s"`.

**Imports:**
- Prefer concise imports:
  ```python
  from rbacx import Guard, Subject, Action, Resource, Context, HotReloader, load_policy
  ```

**Loaders:**
- Replace `PolicyManager` / `ReloadingPolicyManager` with `HotReloader`.

**Policy schema:**
- You can now use `algorithm: "first-applicable"` in policy sets.


## 0.5.2 — 2025-09-16

**Critical hotfix — please update.**

### Security
- Guard’s decision logging now passes the entire evaluation environment under `env` to the `DecisionLogSink`. This ensures `DecisionLogger` can apply redaction/obligation rules consistently. Previous versions could emit sensitive fields in cleartext at the top level; this release protects logs via proper redaction.

### Fixed
- Declare and enforce `Requires-Python >= 3.10` (package metadata + runtime check) to prevent import/collection errors on older interpreters.

_No public API changes._


## 0.5.1 — 2025-09-16

### Added
- New compiler edge tests covering normalization of `actions` (dict keys, sets, generators), wildcard and list/tuple types for `resource.type`, and invalid inputs (None, wrong types).
- Tests for policyset vs policy, empty rule selection, unknown algorithm fallback.
- Integration test for Flask adapter: `require_access(add_headers=True)` verifying header and reason field behavior.

### Fixed
- Guard constructor signature aligned: removed deprecated `obligations` parameter usage in tests.
- Flask adapter: reason header checked instead of JSON body field to match actual behavior.
- S3 store checksum and ETag parsing corrections in tests; tests skip when `boto3` missing.

### Coverage
- Compiler module coverage raised from ~82% to ~95%, closing many branch-cases and guard paths.


## 0.5.0 — 2025-09-14

### Added
- Decision logger: **JSON serialization option** for events and **configurable log level**.

### Changed
- Ports: renamed protocol `DecisionLogger` → `DecisionLogSink` to clarify outbound logging sink.
- Docs: updated `highlights.md` and `index.md`.

### Fixed
- Metrics: `rbacx.metrics.otel` and `rbacx.metrics.prometheus` now explicitly import and implement `MetricsSink`, aligning implementations with the interface.

### Removed
- Telemetry: removed package marker and unused duplicate implementations (simple Prometheus sink and decision logger).
- Docs: removed redundant `decision_log` section from `api.md`.

### Migration / Notes
- Update imports and type hints:
  ```python
  # before
  from rbacx.core.ports import DecisionLogger
  # after
  from rbacx.core.ports import DecisionLogSink
  ```
- If you referenced removed telemetry implementations, switch to the sinks in `rbacx.metrics.prometheus` / `rbacx.metrics.otel` and the logging adapter in `rbacx.logging`.
- To record latency histograms, implement optional `MetricsObserve` in your sink (e.g., `PrometheusMetricsObserver`).


## 0.4.3 — 2025-09-13

### Fixed
- Django decorator: added stub for `HttpRequest` to support `from django.http import HttpRequest` in decorators so tests with minimal Django no longer fail.
- Django decorator: ensure `audit=False` mode properly raises `PermissionDenied` or returns `HttpResponseForbidden` (status 403).
- Litestar adapter middleware: fixed importing issues by using correct stub for `AbstractMiddleware` and isolating imports so real Litestar is not required during test collection.
- HTTP policy source: improved import isolation for `requests`: test now forces `ImportError` on missing `requests` module so code path for missing dependency is covered.

### Added
- New integration tests for `rbacx.adapters.django.decorators` covering `audit=True` vs `audit=False`.
- Additional branches covered in `rbacx.metrics.otel` and `rbacx.metrics.prometheus` for missing-client/SDK and minimal stub scenarios.
- Additional test for HTTP source missing dependency behaviour.

### Changed
- Test coverage increased; several formerly unstable or failing test cases are now reliable under stubbed dependencies.

### Migration / Notes
- If you have custom decorators or settings relying on `HttpRequest` being available, ensure you consider the new stub behaviour in tests.
- For users who override Django adapters or decorator behaviour: check that your `audit` configuration is respected (i.e. `audit=True` allows vs `audit=False` denies).


## 0.4.2 — 2025-09-13
### Fixed
- **HotReloader example** in README updated to new feature.

## 0.4.1 — 2025-09-13

### Added
- **HotReloader** startup controls:
  - `initial_load: bool = False` — when `True`, the first `check_and_reload()` loads the current policy without priming the ETag (safe startup).
  - `check_and_reload(force: bool = False)` — `force=True` bypasses the ETag check and loads the policy unconditionally.
  - `start(..., initial_load: bool | None = None, force_initial: bool = False)` — optional synchronous initial load before the polling thread starts; `force_initial=True` ignores ETag for that first load.
- Diagnostics: exposed properties remain (`last_etag`, `last_reload_at`, `last_error`, `suppressed_until`) for observability.
- Documentation: expanded **Policy loading (hot reload)** page with startup patterns and operational guidance.

### Changed
- Default behavior remains **backwards-compatible**: `initial_load=False` primes the ETag at construction; the first `check_and_reload()` is a NO-OP unless the source’s ETag changes.
- Logging/robustness: clearer messages on force-loaded vs. ETag-driven reloads; unchanged backoff + jitter strategy on errors.

### Deprecated
- **`rbacx.policy.loader.ReloadingPolicyManager`** — constructing this wrapper now emits a `DeprecationWarning` and a log warning; it delegates to `HotReloader` with legacy semantics (`initial_load=False`).
- Reminder: **`rbacx.store.manager.PolicyManager`** remains deprecated; prefer `HotReloader` with a `PolicySource` (e.g., `FilePolicySource`).

### Tests
- Added/updated integration tests to cover:
  - `initial_load=True` (loads on the first check).
  - `force=True` path regardless of ETag.
  - `start(initial_load=True, force_initial=True)` synchronous bootstrap.
  - Deprecation warnings for `ReloadingPolicyManager` and compatibility delegation.

### Migration
- For **safe startup**, construct `HotReloader(..., initial_load=True)` and call `check_and_reload()` during app boot, or call `start(initial_load=True, force_initial=True)`.
- Replace `ReloadingPolicyManager` (and legacy `PolicyManager`) with `HotReloader`:

  ```python
  # BEFORE (deprecated)
  from rbacx.store.manager import PolicyManager
  mgr = PolicyManager(guard, source)

  # AFTER
  from rbacx.policy.loader import HotReloader
  mgr = HotReloader(guard, source, initial_load=True)
  mgr.check_and_reload()


## 0.4.0 — 2025-09-13

### Added
- **S3PolicySource** with flexible change detection and checksum fallback.
- **HotReloader**: unified, documented policy reloader with consistent behavior across sources.
- Web adapters: robust `require_access(...)` wrappers for **Starlette** and **FastAPI** that always return ASGI-callable responses in route/decorator mode; optional denial headers (`x-rbacx-reason`) retained.
- New/updated examples (including Litestar) and docs for adapters, policy stores, audit mode, and quickstart.

### Changed
- Storage: `FilePolicySource` and `HotReloader` internals streamlined; improved reload semantics and portability (Windows tempfiles).
- Tests overhauled for web adapters; CI coverage badge updated.
- Restored legacy `PolicyManager` constructor signature and initial apply semantics to preserve short-term compatibility (see **Deprecated**).

### Deprecated
- `rbacx.store.manager.PolicyManager` — use `rbacx.policy.loader.HotReloader` instead for consistent reload behavior.

### Fixed
- Starlette/FastAPI adapters: resolved coroutine vs callable issues and `JSONResponse` callability when tests monkeypatch response classes.
- Django/DRF test flakiness and several example bugs:
  - `basic_quickstart.py`: rule specificity now matches compiler bucket selection → correct **permit**.
  - `conditions_time.py`: time condition reads `context.when` (not `context.attrs.when`).
  - `hotreload_file.py`: prints decision effect and closes/rewrites temp files correctly on Windows.

### Migration
- Replace `PolicyManager` with `HotReloader`:

  ```python
  # BEFORE (deprecated)
  from rbacx.store.manager import PolicyManager
  mgr = PolicyManager(guard, source)

  # AFTER
  from rbacx.policy.loader import HotReloader
  mgr = HotReloader(guard, source)
  mgr.check_and_reload()


## 0.3.2 - 2025-09-11

### Fixed
- **Coverage badge** link in README updated to absolute raw GitHub URL so it displays correctly on PyPI.

## 0.3.1 — 2025-09-11

### Fixed
- **Architecture diagram** now renders correctly on GitHub Pages:
  - enabled native Mermaid support via `pymdownx.superfences` with a `mermaid` custom fence in `mkdocs.yml`.
- Resolved docs build error caused by older **mkdocstrings ↔ mkdocs-autorefs** combo
  (`AttributeError: 'dict' object has no attribute 'link_titles'`) by upgrading both and
  adding `autorefs` to `plugins`.

### Changed
- **Docs toolchain upgraded** and pinned in CI:
  - `mkdocs` `1.6.x`
  - `mkdocs-material` `>=9.5.19,<10`
  - `mkdocstrings[python]` `>=0.26.2,<1`
  - `mkdocs-autorefs` `>=1.4.2,<2`
- Updated `[project.optional-dependencies].docs` in `pyproject.toml` to reflect the same versions.

### Notes
- No changes to the runtime package or public API. Documentation-only maintenance release.


## 0.3.0 — 2025-09-11
### Added
- **Landing page** (`docs/index.md`) with philosophy, Quick start, and a documentation map.
- **Decision object** section in `docs/api.md` describing the exact fields returned by `Guard.evaluate*`.
- **Why choose RBACX** and **Highlights** pages refined and consolidated.

### Changed
- **Navigation restructured** in `mkdocs.yml` (Getting started / Concepts / Policy / Integration / Observability / Performance / Operations / Reference).
- **Examples updated** to use `from rbacx.core.engine import Guard` and `evaluate_sync(...)`.
- **Hot-reload documentation** (`policy_loading.md`) aligned with current behavior (ETag polling, `Guard.set_policy(...)`).
- Wording and tone adjusted to be **developer-centric** (more facts, fewer opinions).

### Fixed
- Removed duplicated introductions across multiple pages (kept a single canonical intro).
- Corrected minor terminology mismatches and outdated snippets in docs.

### Removed
- Repeated “what is RBACX / RBAC+ABAC / hot reload” blurbs from subpages.

### Notes
- **No breaking changes.** Library runtime and public API unchanged in this release.


## 0.2.1 — 2025-09-11
### Changed
- **Test suite layout:** Reorganized into a layered structure for clarity and faster targeted runs:
  - `tests/unit/{core,dsl,engine,imports,logging,metrics,pkg,policyset}`
  - `tests/integration/{adapters/{asgi,django,flask,litestar,starlette,web},engine,metrics,storage,store,telemetry}`
  - `tests/e2e/cli`

### Added
- **Dev/test dependencies:** `pytest-asyncio` to enable first-class testing of `async def` tests and async fixtures.


## 0.2.0 — 2025-09-10
### Improved
- **Test Coverage**: Expanded test suite to push overall coverage above 80%, especially around middleware, adapters, and core logic.
- **CI Pipeline**: Integrated code coverage badge generation and automated updates to README via GitHub Actions.

### Added
- New tests for:
  - Django middleware factories
  - Starlette adapter behavior with/without dependencies
  - ASGI access log functionality
  - CLI tooling and argument parsing
  - Core engine, policy evaluation, and policy-set logic
  - Storage and telemetry modules

### Fixed
- Resolved test collection errors due to missing package imports in CI—corrected install strategy to ensure modules are discoverable (`pip install -e .`) before running pytest.


## 0.1.1 — 2025-09-09
### Fixed
- MkDocs build: added `paths: [src]`, installed `mkdocstrings(-python)` in CI; fixed nav paths.
- API docs: ensured packages are importable for mkdocstrings; added missing `__init__.py`.
- CI: split workflows (CI/Docs/Release), coverage artifact on Python 3.11 only.
- mypy: ignore_missing_imports overrides for optional frameworks (Django/Litestar).

### Changed
- README/docs polishing; real links to repo and Pages.

## 0.1.0 — Initial public release
- Type-safe condition evaluation with strict type mismatch reporting
- Policy algorithms: deny-overrides, permit-overrides, first-applicable
- Policy sets evaluator
- Hot reload helpers (file source + polling manager)
- Linter for overlapping/required/duplicate rules
- Examples and updated docs
