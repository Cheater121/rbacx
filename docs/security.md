
# Security

- **RBACX 2.0.0 secure defaults (three breaking changes):**
  `Guard(strict_types=True)`, `HTTPPolicySource(block_private_ips=True)` and
  `HotReloader(on_source_error="deny")` are now the defaults. Legacy type
  comparisons can stop matching; private/intranet HTTP policy sources are
  blocked without an explicit trusted-source opt-out; a detected policy-source
  outage now immediately denies access (`reason="stale_policy"`).
  `HotReloader(max_staleness=None)` is **unchanged** and does not detect a
  silently stopped poller: configure a finite limit for production remote
  policies. See the [1.x to 2.0 migration guide](migration_1_to_2.md#critical-defaults-changed-in-200).

- **AI policy prompts:** OpenAPI descriptions, operation IDs,
  extensions, examples and titles are excluded from generation input. The
  actual prompt receives a bounded JSON projection with validated resource
  names, URI paths and numeric status codes. Validator errors and caller
  context are JSON-quoted; embedded role/system markers remain untrusted data.
  This is prompt-injection *mitigation*, not a proof of policy correctness:
  review all generated permits and test tenant/owner/role isolation before
  production activation. See [AI policy authoring](ai_policy_authoring.md#untrusted-openapi-metadata-and-prompt-injection).

- **Deny-side challenge metadata:** explicit deny decisions never
  execute obligations or hand executable obligations to the PEP. A matching
  `http_challenge` with `on: deny` may set `Decision.challenge` without changing
  `allowed=False`; `Decision.obligations` remains `[]`. Only the winning deny
  contributes a hint, including in nested PolicySets. Failed permit-side
  checks also clear pending obligations. The PEP must choose appropriate
  HTTP status/headers and not expose internal reasons. See
  [Obligations & Challenges](obligations.md#obligations-targeting-deny).
- **Starlette adapter:** async endpoints use native `Guard.evaluate_async`
  where available; legacy sync guard methods are offloaded to worker threads.
  Denials have a generic `{"detail": "Forbidden"}` response body. Internal
  reason text is only exposed through `X-RBACX-Reason` when a developer
  explicitly opts in with `add_headers=True`, so leave it disabled on
  publicly accessible endpoints. A checker exception never allows the
  protected handler to run. See [Starlette adapter](web_adapters.md#starlette-decorator).
- **ASGI middleware:** `RbacxMiddleware` defaults to enforcing HTTP
  authorization and now requires a callable `build_env`. Missing builders and
  unknown `mode` values raise `ValueError` at initialization rather than
  silently forwarding requests. Use `mode="inject"` only when authorization is
  intentionally handled elsewhere. WebSocket scopes are not enforced; see
  [Web framework adapters](web_adapters.md#framework-agnostic-asgi-middleware).
- **Condition operators:** unsupported or ambiguous condition
  operators deny the entire policy with `reason="invalid_condition"`, before
  rule selection, short-circuiting or nested PolicySet evaluation. Negated
  unknown operators cannot become grants. The linter reports
  `INVALID_CONDITION`; see [Policy authoring](policy_authoring.md#unknown-condition-operators).
- **PolicySet algorithms:** unknown or malformed combining algorithms
  fail closed with `reason="invalid_algorithm"`, before any child is evaluated.
  This includes invalid algorithms nested beneath an earlier permit. The
  supported algorithms are `deny-overrides`, `permit-overrides`, and
  `first-applicable`; omitting the field defaults to `deny-overrides`.
- Validate policies (JSON Schema 2020-12) before applying. The
  schema now agrees with the runtime on optional `resource`/`resource.type`,
  legacy `attributes`, child `id`, and recursive PolicySets. A rule without
  `resource` is valid but targets **all** resources; use explicit selectors
  for new policies. Both `attrs` and `attributes` in one selector are invalid.
  Validation checks structure, not the security intent of a wildcard rule.
- Avoid logging sensitive data; apply masking obligations to payloads. When using `DecisionLogger`, prefer `use_default_redactions=True` (if you don't pass explicit `redactions`) and consider `max_env_bytes` to bound payload size.
- Reload policies atomically (HotReloader already re-computes etag).
- `Guard` keeps a private deep copy of the active policy. Edits to the
  original dictionary or to `guard.policy` (a defensive snapshot) do **not**
  modify access decisions. Apply changes with `guard.set_policy(new_policy)`
  or `guard.update_policy(new_policy)`; assignment to `guard.policy` also
  invokes safe replacement for compatibility. Replacement recompiles the
  policy, updates its ETag and clears cached decisions. Never rely on in-place
  mutation to publish security rule changes.
- Consider step-up auth challenges (e.g., MFA) for high-risk actions.
- `Guard` fails closed when a custom `obligation_checker` raises: the final
  decision is `deny` with `reason="obligation_failed"`, and executable handlers
  are not run. See [Obligations & Challenges](obligations.md#errors-in-custom-checkers).
- built-in step-up and reauthentication obligations fail closed when
  configured numeric limits or observed authentication values are missing,
  negative or invalid. Never interpret a missing `reauth_age_seconds` as zero.
- a malformed conditional obligation cannot silently disable an
  authorization requirement; condition evaluation type/depth errors cause
  `deny` before executable handlers can run. See
  [Conditional obligations](obligations.md#conditional-obligations).
- Shared decision caches never transfer results between
  separate `Guard` instances. ReBAC cross-request caching is disabled by
  default. Opt in with an **authoritative** `acl_revision` callback only when
  each ACL mutation atomically advances a globally visible revision. RBACX
  reads the revision before/after using the cache and denies access if the
  revision source fails or keeps changing; eventual consistency of an external
  provider is not repaired by this mechanism. See [Decision Caching](caching.md).
- Local ReBAC traversal uses a `deque` BFS with a
  bounded fanout and pending queue (`max_fanout`, `max_queue`), in addition to
  depth, visited-node and deadline limits. Exceeding work/queue budgets fails
  closed (`False`). Tune budgets to production graph sizes without disabling
  limits; see [Local ReBAC](rebac/local.md#safety-limits-caveats).
- Local ReBAC evaluates caveats on every `TupleToUserset` edge
  (parent/group grants), not just direct subject relations. False, unknown,
  or failing caveats block that path; see [Local ReBAC](rebac/local.md#conditional-tuples-caveats).
- Malformed resource selectors fail closed with
  `reason="invalid_resource"` even when another rule would permit access.
  The `resource` field must be a mapping when present; `resource.attrs` and
  legacy `resource.attributes` must each be mappings and cannot coexist.
  Missing `resource` and empty `attrs: {}` retain intentional legacy wildcard
  semantics. The linter reports `INVALID_RESOURCE`; see
  [Policy authoring](policy_authoring.md#core-concepts).
- Rule effects are mandatory. Missing, null, unknown, or malformed
  `effect` values fail closed with `reason="invalid_effect"` before any rule
  evaluation, including compiled evaluation and nested PolicySets. This avoids
  implicit permits from incomplete policies. Check policy files with
  `rbacx lint` (`INVALID_EFFECT`) and JSON Schema validation.
- `DecisionLogger` fails closed if configured redactions cannot be
  applied: it logs `{"_redaction_failed": true}` in place of `env`, not
  unmasked request context. The logger does not include exception details in
  this path. Invalid negative or excessively sparse list indices cannot
  overwrite existing items or allocate unbounded memory. See
  [Logging](logging.md) and [Obligations](obligations.md#masking-and-redaction-paths).
- `==` and `!=` reject absent or null operands (also within `not`),
  preventing missing tenant IDs from authorizing each other. In the default
  strict mode, equality and resource matches require identical runtime types: `True` is
  different from `1`, and `1` is different from `1.0`. See
  [Types](types.md).


> **Condition depth limit:** `eval_condition` limits
> `and`/`or`/`not` nesting to `MAX_CONDITION_DEPTH` (default 50) to prevent a
> maliciously crafted policy from exhausting the Python call stack.  A rule
> whose condition exceeds this limit is treated as a non-match (fail-closed)
> with `reason = "condition_depth_exceeded"`.  Legitimate policies rarely
> exceed 5–10 levels of nesting; the default limit is intentionally generous.


> **Compiled/interpreted equivalence:** the compiled decision path is always
> semantically equivalent to the interpreter for all combining algorithms.
> In particular, a `deny` rule at any resource-specificity level (wildcard,
> type-only, attrs-constrained, or id-specific) correctly overrides a `permit`
> rule at any other level under `deny-overrides`, and the same holds for the
> other algorithms.  When upgrading from older policies, test permit/deny rules at different
> resource-specificity levels to confirm intended behavior.

> **Note (caching):** when using shared/external caches, avoid putting sensitive data into keys/metadata and choose a backend that fits your security requirements. Caching is disabled by default; `DefaultInMemoryCache` is an opt-in per-process cache.

> **HTTPPolicySource:** `HTTPPolicySource` validates the URL
> scheme against an `allowed_schemes` whitelist. With `block_private_ips=True`,
> the source also blocks DNS-resolved non-public IP destinations at **connect
> time**, pins TCP sockets to validated IPs to prevent DNS rebinding, refuses
> cross-origin redirects, and ignores ambient HTTP proxies. TLS verification,
> timeout and same-origin redirects remain configurable via `verify_ssl`,
> `timeout` and `allow_redirects`. The security flag is opt-in to preserve
> compatibility, so explicitly enable it for untrusted remote policy URLs.
> See [Policy stores](policy_stores.md#httppolicysource-security-parameters).

## Invalid policy updates

`Guard` validates new policies on construction and replacement. Invalid startup
policy raises `PolicyValidationError`. A failed replacement is **not silently
ignored**: `guard.policy_state == "INVALID"` blocks permits by default with
`reason="invalid_policy"`, even if the previous policy contained a grant.
The last valid snapshot and ETag are retained only for diagnostics and an
explicit recovery attempt; cached permits cannot override `INVALID`.

`on_invalid_policy="keep_last_valid"` opts out of this fail-closed policy for
operators who knowingly accept delayed revocation. A *transport* outage is
different: HotReloader marks `STALE` and **defaults to
`on_source_error="deny"` in 2.0.0** (immediate `stale_policy` denial once the
outage is detected). For legacy availability semantics, explicitly use
`on_source_error="keep_last_valid"`. This is a separate, documented policy.
To prevent indefinite use of unverified privileges, configure `HotReloader(max_staleness=seconds)` with a
positive, finite limit. This causes `reason="stale_policy"` at the freshness
deadline **even if a network outage is still within backoff, no polling is
running, or a stale permit was cached**. The limit starts at reloader creation
and is renewed only on successful upstream validation or confirmation of an
unchanged ETag, not on failure or a local policy replacement. Applications
must monitor `INVALID` and `STALE` via `policy_state` / `policy_error` and the
expiry log event. `max_staleness=None` remains the default, so an undetected
outage or stopped poller imposes no automatic time limit. For production
remote policies, a finite freshness limit is recommended. An unlimited outage
grace period requires explicitly choosing `on_source_error="keep_last_valid"`.


### AI policy semantic acceptance tests

A valid DSL policy may still authorize unintended cross-tenant, cross-owner, or
role-privileged access. Supply trusted `SecurityCase` assertions to
`AIPolicy.from_schema(..., security_cases=[...])` before activating AI-produced
policies. RBACX evaluates each asserted permit/deny with a standalone Guard using
the default `strict_types=True` behavior (RBACX 2.0.0). It raises
`PolicySecurityError` on mismatch; failing refinements do not
replace the previous accepted session policy. Always include both expected
permits and expected denials. This is an opt-in, finite acceptance suite, not a
proof of security or a replacement for full integration tests and human review.
See `docs/ai_policy_authoring.md` for the API and examples.

### Decision-cache key privacy

`Guard` no longer embeds normalized subject/resource/context data into external
cache keys. It uses HMAC-SHA256 with a fresh secret for each `Guard` lifetime;
keys contain only an instance namespace, the policy ETag, a format marker and an
opaque digest. This protects low-entropy identifiers from simple dictionary
attacks against Redis key listings or diagnostic logs. Cache values are **not**
automatically encrypted or redacted: restrict access to external cache servers,
use transport encryption, and never expose their contents publicly. The change
intentionally invalidates legacy raw-environment cache keys.


### Observing remote-policy freshness

Use `HotReloader(max_staleness=...)` for fail-closed freshness enforcement and
check `reloader.diagnostics.policy_state` in a health endpoint. `STALE` may
mean a temporary transport error even if the configured grace period still
allows last-known-good decisions; it is **not** equivalent to a deny unless
`on_source_error="deny"` (now the default) or the freshness deadline has
expired. Invalid policies stay `INVALID` until a valid policy is installed. See
[`observability_stack.md`](observability_stack.md) for a Prometheus collector
and alert examples. Do not expose `last_error` (which is an exception object)
or `last_etag` from external health endpoints; the `diagnostics` snapshot
is specifically designed not to contain sensitive source data.
