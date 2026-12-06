import asyncio
import hashlib
import hmac
import inspect
import json
import logging
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
from functools import lru_cache
from importlib import resources
from secrets import token_bytes
from typing import Any, ClassVar, cast
from uuid import uuid4

from .cache import AbstractCache
from .decision import Decision, RuleTrace
from .helpers import maybe_await
from .model import Action, Context, Resource, Subject
from .obligations import BasicObligationChecker
from .policy import decide as decide_policy
from .policyset import decide as decide_policyset
from .ports import (
    DecisionLogSink,
    MetricsSink,
    ObligationChecker,
    RelationshipChecker,
    RoleResolver,
)
from .relctx import EVAL_LOOP, REL_CHECKER, REL_LOCAL_CACHE


@lru_cache(maxsize=1)
def _policy_validator() -> Any:
    """Reuse a checked JSON Schema validator across decisions and reloads."""
    from jsonschema import Draft202012Validator

    schema = json.loads(
        resources.files("rbacx.dsl").joinpath("policy.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class PolicyValidationError(ValueError):
    """The candidate policy failed validation and was not activated."""


def _validate_candidate(policy: dict[str, Any]) -> None:
    """Validate the candidate without touching the currently active generation.

    An empty mapping remains a supported, deny-all bootstrap policy. All
    other policies must satisfy the published JSON Schema and the runtime
    safety checks, which also reject unrecognized policy operators.
    """
    if policy == {}:
        return
    try:
        from .policyset import (
            _algorithms_supported,
            _rule_conditions_supported,
            _rule_effects_supported,
            _rule_resources_supported,
        )

        _policy_validator().validate(policy)
        if not (
            _algorithms_supported(policy)
            and _rule_conditions_supported(policy)
            and _rule_effects_supported(policy)
            and _rule_resources_supported(policy)
        ):
            raise PolicyValidationError("policy contains an invalid rule, condition, or algorithm")
    except PolicyValidationError:
        raise
    except Exception:
        raise PolicyValidationError("policy validation failed") from None


try:
    # optional compile step to speed up decision making
    from .compiler import compile as compile_policy
except Exception:  # pragma: no cover - compiler is optional
    compile_policy = None  # type: ignore[assignment]

logger = logging.getLogger("rbacx.engine")


def _now() -> float:
    """Monotonic time for durations."""
    return time.perf_counter()


def _freshness_now() -> float:
    """Monotonic time for the maximum age of a confirmed source revision."""
    return time.monotonic()


class ObligationNotMetError(Exception):
    """Raised by an obligation handler when the obligation cannot be satisfied.

    Raising this exception from a handler registered via
    :meth:`Guard.register_obligation_handler` causes the engine to flip the
    decision to ``deny`` with ``reason="obligation_failed"``.

    Args:
        message: human-readable description of why the obligation was not met.
        challenge: optional machine-readable challenge string (e.g. ``"mfa"``,
            ``"step_up"``).  When set, the value is propagated to
            :attr:`~rbacx.core.decision.Decision.challenge` so the PEP can
            issue the appropriate response header (e.g. ``WWW-Authenticate``).

    Example::

        from rbacx.core.engine import ObligationNotMetError

        def require_mfa(decision, context):
            if not context.attrs.get("mfa"):
                raise ObligationNotMetError("MFA required", challenge="mfa")
    """

    def __init__(self, message: str = "", *, challenge: str | None = None) -> None:
        super().__init__(message)
        self.challenge: str | None = challenge


class Guard:
    """Policy evaluation engine.

    Holds a policy or a policy set and evaluates access decisions.

    Design:
      - Single async core `_evaluate_core_async` (one source of truth).
      - Sync API wraps the async core; if a loop is already running, uses a
        class-level ThreadPoolExecutor (created lazily, shared across all Guard
        instances) to avoid the overhead of spawning a new thread pool on every
        call.
      - DI (resolver/obligations/metrics/logger) can be sync or async; both supported via `maybe_await`.
      - CPU-bound evaluation is offloaded to a thread via `asyncio.to_thread`.
    """

    # Shared executor for evaluate_sync() when called from a running event loop.
    # Created lazily on first use; one thread is sufficient because each submitted
    # coroutine runs its own asyncio.run() and does not block the worker thread
    # while awaiting I/O.
    _executor: ClassVar[ThreadPoolExecutor | None] = None

    def __init__(
        self,
        policy: dict[str, Any],
        *,
        logger_sink: DecisionLogSink | None = None,
        metrics: MetricsSink | None = None,
        obligation_checker: ObligationChecker | None = None,
        role_resolver: RoleResolver | None = None,
        relationship_checker: RelationshipChecker | None = None,
        acl_revision: Callable[[], str | int | Awaitable[str | int]] | None = None,
        cache: AbstractCache | None = None,
        cache_ttl: int | None = 300,
        strict_types: bool = True,
        validate_policy: bool = True,
        on_invalid_policy: str = "deny",
    ) -> None:
        if on_invalid_policy not in ("deny", "keep_last_valid"):
            raise ValueError("on_invalid_policy must be 'deny' or 'keep_last_valid'")
        self._validate_policy = bool(validate_policy)
        self._on_invalid_policy = on_invalid_policy
        # Startup has no last-known-good policy: fail before creating an active Guard.
        if self._validate_policy:
            _validate_candidate(policy)
        self._policy_state = "ACTIVE"
        self._policy_error: Exception | None = None
        self._deny_when_stale = False
        self._source_max_staleness: float | None = None
        self._source_confirmation_deadline: float | None = None
        self._freshness_expired = False
        # Keep a private snapshot: callers may mutate the dictionary they supplied.
        self._policy: dict[str, Any] = deepcopy(policy)
        self.logger_sink = logger_sink
        self.metrics = metrics
        self.obligations: ObligationChecker = obligation_checker or BasicObligationChecker()
        self.role_resolver = role_resolver
        # Optional decision cache (per-Guard instance by default)
        self.cache: AbstractCache | None = cache
        # A shared cache must never reuse another Guard's decision. A fresh
        # namespace also makes entries from older Guard lifetimes unusable.
        self._cache_namespace: str = uuid4().hex
        # Per-Guard HMAC secret prevents low-entropy values in remote cache keys
        # from being recovered via offline dictionary attacks. Never log/export it.
        self._cache_key_secret: bytes = token_bytes(32)
        self.cache_ttl: int | None = cache_ttl
        self.policy_etag: str | None = None
        self._compiled: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        self.strict_types: bool = bool(strict_types)
        self.relationship_checker = relationship_checker
        # ReBAC cross-request caching requires an explicit, authoritative ACL
        # revision supplier shared by all writers and app instances.
        self.acl_revision = acl_revision
        # Registry of executable obligation handlers.
        # Keys are obligation type strings; values are sync or async callables.
        self._obligation_handlers: dict[str, Any] = {}
        # Guards atomic replacement of policy / etag / compiled function.
        # RLock allows re-entrant acquisition: set_policy -> _recompute_etag -> clear_cache
        # can all hold the lock in the same thread without deadlocking.
        self._policy_lock: threading.RLock = threading.RLock()

        self._recompute_etag()

    @property
    def policy(self) -> dict[str, Any]:
        """Return a defensive snapshot of the active policy.

        Mutating this dictionary cannot change authorization decisions. Use
        :meth:`set_policy` to apply changes and invalidate cached decisions.
        """
        with self._policy_lock:
            return deepcopy(self._policy)

    @policy.setter
    def policy(self, policy: dict[str, Any]) -> None:
        """Replace the policy safely (compatibility with direct assignment)."""
        self.set_policy(policy)

    @property
    def policy_state(self) -> str:
        """Current ACTIVE, INVALID, or STALE state, including freshness expiry."""
        with self._policy_lock:
            self._source_is_expired()
            return self._policy_state

    @property
    def policy_error(self) -> Exception | None:
        """Most recent policy validation or source error, if any."""
        with self._policy_lock:
            return self._policy_error

    def _configure_source_freshness(self, max_staleness: float) -> None:
        """Start a bounded grace period for the authoritative policy source.

        The initial Guard snapshot is usable until this deadline, but has not
        yet been confirmed by the upstream. Merely changing the Guard policy
        does not count as a successful upstream check.
        """
        with self._policy_lock:
            self._source_max_staleness = max_staleness
            self._source_confirmation_deadline = _freshness_now() + max_staleness
            self._freshness_expired = False

    def _source_is_expired(self) -> bool:
        """Enforce freshness on every decision, independently of polling."""
        with self._policy_lock:
            deadline = self._source_confirmation_deadline
            if deadline is None or _freshness_now() < deadline:
                return False
            if not self._freshness_expired:
                self._freshness_expired = True
                logger.error("RBACX: policy source freshness deadline exceeded; denying access")
            if self._policy_state != "INVALID":
                # A manual set_policy() may have made the Guard ACTIVE since
                # the last expiry. Without upstream confirmation it must not
                # resurrect an expired permission or an ACTIVE status.
                if self._policy_state == "ACTIVE":
                    self._policy_state = "STALE"
                    self._policy_error = TimeoutError("policy source freshness deadline exceeded")
                if not self._deny_when_stale:
                    self._deny_when_stale = True
                    self.clear_cache()
            return True

    def reject_policy(self, error: Exception) -> None:
        """Record an invalid source policy without activating it."""
        with self._policy_lock:
            self._policy_state = "INVALID"
            self._policy_error = error
            self._deny_when_stale = False
            self.clear_cache()

    def mark_source_unavailable(self, error: Exception, *, deny: bool = False) -> None:
        """Mark transport/source failure separately from an invalid policy."""
        with self._policy_lock:
            if self._policy_state == "INVALID":
                # Preserve the validation failure for diagnostics, but a
                # subsequent transport error must still honor deny-on-error
                # even if invalid-policy fallback was explicitly enabled.
                if deny:
                    self._deny_when_stale = True
                    self.clear_cache()
                return
            self._policy_state = "STALE"
            self._policy_error = error
            self._deny_when_stale = deny
            if deny:
                self.clear_cache()

    def mark_source_available(self) -> None:
        """Confirm upstream freshness and recover from a transient source error."""
        with self._policy_lock:
            if self._source_max_staleness is not None:
                self._source_confirmation_deadline = _freshness_now() + self._source_max_staleness
                self._freshness_expired = False
            if self._policy_state == "STALE":
                self._policy_state = "ACTIVE"
                self._policy_error = None
                self._deny_when_stale = False

    def _blocked_reason(self) -> str | None:
        with self._policy_lock:
            expired = self._source_is_expired()
            if self._policy_state == "INVALID" and self._on_invalid_policy == "deny":
                return "invalid_policy"
            # Even explicit keep_last_valid cannot extend an expired grace
            # period; expiry must also override cached permit decisions.
            if expired or self._deny_when_stale:
                return "stale_policy"
        return None

    # ---------------------------------------------------------------- set/update

    def register_obligation_handler(
        self,
        obligation_type: str,
        handler: Any,
    ) -> None:
        """Register an executable handler for a specific obligation type.

        When ``Guard`` produces a ``permit`` decision that carries an obligation
        of the given *obligation_type*, it automatically calls the registered
        *handler* instead of (or in addition to) returning the obligation in
        ``Decision.obligations``.

        If the handler raises :class:`~rbacx.core.engine.ObligationNotMetError`
        the decision is flipped to ``deny`` with ``reason="obligation_failed"``
        and the exception's ``challenge`` attribute (if set) is propagated to
        ``Decision.challenge``.  Any other exception is treated as a handler
        error: it is logged and the decision is also flipped to ``deny``
        (fail-closed semantics).

        Registering a handler for a type that already has one **replaces** the
        previous handler.

        Handler signature::

            def handler(decision: Decision, context: Context) -> None:
                # raise ObligationNotMetError on failure
                ...

            # async handlers are also supported:
            async def handler(decision: Decision, context: Context) -> None:
                ...

        Args:
            obligation_type: the ``type`` string of the obligation as it
                appears in the policy (e.g. ``"require_mfa"``).
            handler: sync or async callable conforming to the signature above.

        Example::

            from rbacx.core.engine import ObligationNotMetError

            def check_mfa(decision, context):
                if not context.attrs.get("mfa"):
                    raise ObligationNotMetError("MFA not satisfied", challenge="mfa")

            guard.register_obligation_handler("require_mfa", check_mfa)
        """
        self._obligation_handlers[obligation_type] = handler

    def set_policy(self, policy: dict[str, Any]) -> None:
        """Replace policy/policyset.

        Takes a deep snapshot of the input, recompiles it and invalidates
        decision caches. Further mutations of *policy* do not affect this Guard.
        Thread-safe: ``_policy_lock`` protects replacement of the policy,
        its ETag and its compiled evaluator.
        """
        # Validate before publication. A failed candidate MUST NOT be applied.
        try:
            snapshot = deepcopy(policy)
            if self._validate_policy:
                _validate_candidate(snapshot)
        except Exception as exc:
            error = (
                exc
                if isinstance(exc, PolicyValidationError)
                else PolicyValidationError("policy validation failed")
            )
            self.reject_policy(error)
            if error is exc:
                raise
            raise error from exc
        with self._policy_lock:
            self._policy = snapshot
            self._policy_state = "ACTIVE"
            self._policy_error = None
            self._deny_when_stale = False
            self._recompute_etag()
            # Invalidate cache entirely; etag changes will naturally change keys,
            # but clearing avoids memory growth and stale entries.
            self.clear_cache()

    def update_policy(self, policy: dict[str, Any]) -> None:
        """Alias kept for backward-compatibility."""
        self.set_policy(policy)

    # ------------------------------ caching helpers

    @staticmethod
    def _normalize_env_for_cache(env: dict[str, Any]) -> str:
        """Return a deterministic JSON string for cache key construction.

        - sort_keys=True ensures a stable order
        - separators reduce size
        - default=str avoids TypeErrors for non-JSON types by stringifying them.
        - ensure_ascii=False preserves unicode while keeping key stable
        This intermediate canonical representation can contain sensitive data;
        it must never be used directly as a key in a shared cache or logged.
        _cache_key() applies keyed HMAC to it before the backend sees it.
        """
        try:
            return json.dumps(
                env, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False
            )
        except Exception:
            # As a last resort, fall back to repr which is deterministic for basic containers.
            return repr(env)

    def _cache_key(self, env: dict[str, Any], *, acl_revision: str | None = None) -> str | None:
        # By default, ReBAC never uses the cross-request decision cache. A
        # revision must be supplied explicitly AND read successfully first.
        checker = self.relationship_checker
        etag = getattr(self, "policy_etag", None)
        if not etag:
            return None
        normalized = self._normalize_env_for_cache(env).encode("utf-8")
        if checker is not None:
            if acl_revision is None:
                return None
            # Include provider identity to isolate replacements during one
            # Guard's lifetime. Neither the revision nor the request env is
            # exposed in Redis key names.
            normalized += b"\x00rebac:" + str(id(checker)).encode("ascii")
            normalized += b"\x00rev:" + acl_revision.encode("utf-8")
        digest = hmac.new(self._cache_key_secret, normalized, hashlib.sha256).hexdigest()
        return f"{self._cache_namespace}:{etag}:hmac-sha256:{digest}"

    async def _read_acl_revision(self) -> str:
        """Read an authoritative global ACL revision without blocking the loop.

        Failures are handled by the caller as denial. Never use an expired or
        cached revision value as a fallback.
        """
        provider = self.acl_revision
        if provider is None:
            raise ValueError("ACL revision provider is missing")
        if inspect.iscoroutinefunction(provider):
            revision = await maybe_await(provider())
        else:
            revision = await maybe_await(await asyncio.to_thread(provider))
        if isinstance(revision, bool) or not isinstance(revision, (str, int)):
            raise ValueError("ACL revision must be a non-empty str or int")
        token = f"{type(revision).__name__}:{revision}"
        if not str(revision) or len(token) > 256:
            raise ValueError("ACL revision must be non-empty and at most 256 characters")
        return token

    # ---------------------------------------------------------------- decision core (async only)

    async def _decide_async(self, env: dict[str, Any]) -> dict[str, Any]:
        """
        Async decision that keeps the event loop responsive:
        compiled/policy/policyset functions are sync -> offload via to_thread.

        When ``__explain__`` is set in *env* the compiled fast-path is skipped:
        the compiler pre-filters rules by action/resource-type before handing
        them to the interpreter, so action- or resource-mismatched rules would
        never be seen and could not appear in the trace.  The uncompiled path
        passes *all* rules to ``evaluate_policy`` which records every skip.
        """
        with self._policy_lock:
            # Both paths must evaluate the same policy generation. The private
            # snapshot is never modified in place; set_policy replaces it.
            fn = self._compiled
            policy = self._policy
        loop = asyncio.get_running_loop()
        token = EVAL_LOOP.set(loop)
        try:
            # compiled fast-path — bypassed when explain mode is active so that
            # every rule (including skipped ones) appears in Decision.trace.
            if fn is not None and not env.get("__explain__"):
                try:
                    return await asyncio.to_thread(fn, env)
                except Exception:  # pragma: no cover
                    logger.exception("RBACX: compiled decision failed; falling back")

            # policyset vs single policy
            if "policies" in policy:
                return await asyncio.to_thread(decide_policyset, policy, env)

            return await asyncio.to_thread(decide_policy, policy, env)
        finally:
            EVAL_LOOP.reset(token)

    # ---------------------------------------------------------------- evaluation core (single source of truth)

    async def _evaluate_core_async(
        self,
        subject: Subject,
        action: Action,
        resource: Resource,
        context: Context | None,
        *,
        explain: bool = False,
    ) -> Decision:
        start = _now()

        # Build env (resolver may be sync or async)
        roles: list[str] = list(subject.roles or [])
        if self.role_resolver is not None:
            try:
                roles = await maybe_await(self.role_resolver.expand(roles))
            except Exception:
                logger.exception("RBACX: role resolver failed", exc_info=True)
        env: dict[str, Any] = {
            "subject": {"id": subject.id, "roles": roles, "attrs": dict(subject.attrs or {})},
            "action": action.name,
            "resource": {
                "type": resource.type,
                "id": resource.id,
                "attrs": dict(resource.attrs or {}),
            },
            "context": dict(getattr(context, "attrs", {}) or {}),
        }

        if self.strict_types:
            env["__strict_types__"] = True

        if explain:
            env["__explain__"] = True

        # Evaluation results have heterogeneous values (str, list[dict], None).
        # An explicit mapping annotation prevents the locally constructed deny
        # result from narrowing the entire variable to Sequence[str].
        raw: dict[str, Any] | None = None
        cache = getattr(self, "cache", None)
        key: str | None = None

        blocked_reason = self._blocked_reason()
        if blocked_reason is not None:
            raw = {"decision": "deny", "reason": blocked_reason, "obligations": []}

        if raw is None:
            # Version-aware ReBAC caching is opt-in. Read the authoritative
            # revision before AND after using the cache or evaluating a rule.
            # A changed revision invalidates the entire evaluation (including
            # cache hits); retry at most twice, then deny on churn.
            versioned = (
                cache is not None
                and self.relationship_checker is not None
                and self.acl_revision is not None
            )
            # Exit paths are explicit (success, revision failure, or bounded
            # churn). A conditional for-range misleadingly suggests normal
            # exhaustion, which cannot occur and leaves an untestable branch.
            attempt = 0
            while True:
                revision: str | None = None
                if versioned:
                    try:
                        revision = await self._read_acl_revision()
                    except Exception:
                        # Never log the exception message: revision backends
                        # may include secrets in transport failures.
                        logger.error("RBACX: ACL revision unavailable; denying access")
                        raw = {
                            "decision": "deny",
                            "reason": "acl_revision_unavailable",
                            "obligations": [],
                        }
                        break

                raw = None
                key = None
                if cache is not None:
                    try:
                        key = self._cache_key(env, acl_revision=revision)
                        if key:
                            raw = cache.get(key)
                    except Exception:  # pragma: no cover
                        logger.exception("RBACX: cache.get failed")

                cache_miss = raw is None
                if cache_miss:
                    _t1 = REL_CHECKER.set(self.relationship_checker)
                    _t2 = REL_LOCAL_CACHE.set({})
                    try:
                        raw = await self._decide_async(env)
                    finally:
                        REL_CHECKER.reset(_t1)
                        REL_LOCAL_CACHE.reset(_t2)

                if versioned:
                    try:
                        current_revision = await self._read_acl_revision()
                    except Exception:
                        # Never log the exception message: revision backends
                        # may include secrets in transport failures.
                        logger.error("RBACX: ACL revision unavailable; denying access")
                        raw = {
                            "decision": "deny",
                            "reason": "acl_revision_unavailable",
                            "obligations": [],
                        }
                        break
                    if current_revision != revision:
                        if attempt < 2:
                            attempt += 1
                            continue
                        raw = {
                            "decision": "deny",
                            "reason": "acl_revision_changed",
                            "obligations": [],
                        }
                        break

                if cache_miss and cache is not None:
                    try:
                        if key:
                            cache.set(key, raw, ttl=self.cache_ttl)
                    except Exception:  # pragma: no cover
                        logger.exception("RBACX: cache.set failed")
                break

        # Every exit from the retry loop produces a raw decision or a
        # fail-closed deny. Keep that invariant explicit for mypy.
        raw = cast(dict[str, Any], raw)

        # determine effect/allowed with obligations
        decision_str = str(raw.get("decision"))
        effect = "permit" if decision_str == "permit" else "deny"
        allowed = decision_str == "permit"
        # Only obligations targeted at the active permit effect are exposed.
        # Deny-side challenge metadata must never be treated as executable.
        obligations_list = (
            [
                ob
                for ob in raw.get("obligations") or []
                if isinstance(ob, dict) and (ob.get("on") or "permit") == "permit"
            ]
            if allowed
            else []
        )
        challenge = raw.get("challenge")
        # Local variable for reason — never mutate raw (it may be a cached object).
        reason = raw.get("reason")

        if allowed:
            try:
                # Pass the full evaluation env to the checker so that obligation
                # conditions (``condition`` field) can reference subject / resource /
                # action / context attributes via eval_condition.
                # We shallow-copy raw to avoid mutating the (possibly cached) object.
                raw_for_checker: dict[str, Any] = {**raw, "__env__": env}
                ok, ch = await maybe_await(self.obligations.check(raw_for_checker, context))
                allowed = bool(ok)
                if ch is not None:
                    challenge = ch
                # Auto-deny when an obligation is not met
                if not allowed:
                    effect = "deny"
                    reason = "obligation_failed"
            except Exception:
                # Enforcement is fail-closed: a checker error cannot turn a
                # policy permit into access without verified obligations.
                logger.exception("RBACX: obligation checker failed", exc_info=True)
                allowed = False
                effect = "deny"
                reason = "obligation_failed"

        # Build trace: convert raw dicts to RuleTrace objects when present.
        raw_trace = raw.get("trace")
        trace: list[RuleTrace] | None = None
        if isinstance(raw_trace, list):
            trace = [
                RuleTrace(
                    rule_id=str(t.get("rule_id") or ""),
                    effect=str(t.get("effect") or "deny"),
                    matched=bool(t.get("matched")),
                    skip_reason=t.get("skip_reason") or None,
                )
                for t in raw_trace
                if isinstance(t, dict)
            ]

        d = Decision(
            allowed=allowed,
            effect=effect,
            obligations=obligations_list,
            challenge=challenge,
            rule_id=raw.get("last_rule_id") or raw.get("rule_id"),
            policy_id=raw.get("policy_id"),
            reason=reason,
            trace=trace,
        )

        # Executable obligation handlers — invoked for permit decisions only.
        # Handlers receive the fully-built Decision so they can inspect all fields.
        # ObligationNotMetError flips the decision to deny; any other exception
        # is logged and also flips to deny (fail-closed).
        #
        # Conditional obligations: if an obligation carries a ``condition`` field
        # we evaluate it here (same logic as BasicObligationChecker) — skip the
        # handler only when False. Errors deny access (defence in depth even
        # when a custom checker accepts an invalid condition).
        if d.allowed and self._obligation_handlers:
            from .policy import (  # noqa: PLC0415  (deferred to avoid circular import)
                ConditionDepthError,
                ConditionTypeError,
                eval_condition,
            )

            for ob in d.obligations:
                ob_type = (ob or {}).get("type")
                handler = self._obligation_handlers.get(ob_type) if ob_type else None
                if handler is None:
                    continue
                # Respect conditions: False skips the handler; errors deny access.
                ob_condition = (ob or {}).get("condition")
                if ob_condition is not None:
                    try:
                        if not eval_condition(ob_condition, env):
                            continue
                    except (ConditionTypeError, ConditionDepthError):
                        d = Decision(
                            allowed=False,
                            effect="deny",
                            obligations=d.obligations,
                            challenge=d.challenge,
                            rule_id=d.rule_id,
                            policy_id=d.policy_id,
                            reason="obligation_failed",
                            trace=d.trace,
                        )
                        break
                try:
                    await maybe_await(handler(d, context))
                except ObligationNotMetError as exc:
                    d = Decision(
                        allowed=False,
                        effect="deny",
                        obligations=d.obligations,
                        challenge=exc.challenge if exc.challenge is not None else d.challenge,
                        rule_id=d.rule_id,
                        policy_id=d.policy_id,
                        reason="obligation_failed",
                        trace=d.trace,
                    )
                    break
                except Exception:
                    logger.exception(
                        "RBACX: obligation handler %r raised unexpected error (fail-closed)",
                        ob_type,
                    )
                    d = Decision(
                        allowed=False,
                        effect="deny",
                        obligations=d.obligations,
                        challenge=d.challenge,
                        rule_id=d.rule_id,
                        policy_id=d.policy_id,
                        reason="obligation_failed",
                        trace=d.trace,
                    )
                    break

        # Obligations describe work to perform on an *allowed* decision.
        # Never hand executable obligations to the PEP after a denial, even
        # when this denial originated in a failed permit-side requirement.
        if not d.allowed and d.obligations:
            d = replace(d, obligations=[])

        # A concurrent invalid update may have arrived while evaluation ran.
        # Never return a permit from a generation that is now blocked.
        blocked_reason = self._blocked_reason()
        if blocked_reason is not None:
            d = Decision(allowed=False, effect="deny", reason=blocked_reason)

        # metrics (do not use return values; conditionally await)
        if self.metrics is not None:
            labels = {"decision": d.effect}
            try:
                inc = getattr(self.metrics, "inc", None)
                if inc is not None:
                    if inspect.iscoroutinefunction(inc):
                        await inc("rbacx_decisions_total", labels)
                    else:
                        inc("rbacx_decisions_total", labels)
            except Exception:  # pragma: no cover
                logger.exception("RBACX: metrics.inc failed")
            try:
                observe = getattr(self.metrics, "observe", None)
                if observe is not None:
                    dur = max(0.0, _now() - start)
                    if inspect.iscoroutinefunction(observe):
                        await observe("rbacx_decision_seconds", dur, labels)
                    else:
                        observe("rbacx_decision_seconds", dur, labels)
            except Exception:  # pragma: no cover
                logger.exception("RBACX: metrics.observe failed")

        # logging (do not use return value; conditionally await)
        if self.logger_sink is not None:
            try:
                log = getattr(self.logger_sink, "log", None)
                if log is not None:
                    payload = {
                        "env": env,
                        "decision": d.effect,
                        "allowed": d.allowed,
                        "rule_id": d.rule_id,
                        "policy_id": d.policy_id,
                        "reason": d.reason,
                        "obligations": d.obligations,
                    }
                    if inspect.iscoroutinefunction(log):
                        await log(payload)
                    else:
                        log(payload)
            except Exception:  # pragma: no cover
                logger.exception("RBACX: decision logging failed")

        return d

    # ---------------------------------------------------------------- public APIs

    def clear_cache(self) -> None:
        """Clear the decision cache if configured.

        This is safe to call at any time. Errors are swallowed to avoid
        interfering with decision flow.
        """
        cache = getattr(self, "cache", None)
        if cache is not None:
            try:
                cache.clear()
            except Exception:  # pragma: no cover
                logger.exception("RBACX: cache.clear() failed")

    def evaluate_sync(
        self,
        subject: Subject,
        action: Action,
        resource: Resource,
        context: Context | None = None,
        *,
        explain: bool = False,
    ) -> Decision:
        """Synchronous wrapper for the async core.

        - If no running loop in this thread: use asyncio.run() directly.
        - If a loop is running (e.g. called from sync code inside an async
          framework): submit to the class-level ThreadPoolExecutor so the
          worker thread gets its own event loop via asyncio.run().  The
          executor is created lazily and reused across calls to avoid the
          overhead of spawning a new thread pool on every invocation.

        Args:
            explain: when ``True``, populate :attr:`Decision.trace` with a
                per-rule evaluation log.  Has no effect on the decision itself.
        """
        try:
            asyncio.get_running_loop()
            loop_running = True
        except RuntimeError:
            loop_running = False

        if not loop_running:
            return asyncio.run(
                self._evaluate_core_async(subject, action, resource, context, explain=explain)
            )

        # Avoid interacting with the already running loop from sync code.
        def _runner() -> Decision:
            return asyncio.run(
                self._evaluate_core_async(subject, action, resource, context, explain=explain)
            )

        if Guard._executor is None:
            Guard._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="rbacx-sync")
        fut = Guard._executor.submit(_runner)
        return fut.result()

    async def evaluate_async(
        self,
        subject: Subject,
        action: Action,
        resource: Resource,
        context: Context | None = None,
        *,
        explain: bool = False,
    ) -> Decision:
        """True async API for ASGI frameworks.

        Args:
            explain: when ``True``, populate :attr:`Decision.trace` with a
                per-rule evaluation log.  Has no effect on the decision itself.
        """
        return await self._evaluate_core_async(subject, action, resource, context, explain=explain)

    # ---------------------------------------------------------------- batch APIs

    async def evaluate_batch_async(
        self,
        requests: Sequence[tuple[Subject, Action, Resource, Context | None]],
        *,
        explain: bool = False,
        timeout: float | None = None,
    ) -> list[Decision]:
        """Evaluate multiple access requests concurrently, preserving order.

        Runs all requests in parallel via :func:`asyncio.gather`.  The
        returned list has exactly one :class:`Decision` per input tuple, in
        the same order.  If any individual evaluation raises an exception the
        whole batch propagates that exception (fail-fast semantics).

        Args:
            requests: sequence of ``(subject, action, resource, context)``
                tuples.  *context* may be ``None``.
            explain: when ``True``, populate :attr:`Decision.trace` on every
                returned :class:`Decision`.
            timeout: optional wall-clock deadline in seconds for the **entire
                batch**.  When exceeded :class:`asyncio.TimeoutError` is raised
                and no partial results are returned.  ``None`` (default) means
                no deadline.  Useful when individual checks may call a slow
                ReBAC provider (e.g. SpiceDB, OpenFGA) and you need a bound on
                total latency.

        Returns:
            List of :class:`Decision` objects, one per request, preserving
            input order.

        Raises:
            asyncio.TimeoutError: when *timeout* is set and the batch does not
                complete within the allotted time.

        Example::

            decisions = await guard.evaluate_batch_async([
                (subject, Action("read"),   resource1, ctx),
                (subject, Action("write"),  resource1, ctx),
                (subject, Action("delete"), resource2, None),
            ], timeout=2.0)
        """
        if not requests:
            return []

        coros = [self._evaluate_core_async(s, a, r, c, explain=explain) for s, a, r, c in requests]
        gathered = asyncio.gather(*coros)
        if timeout is not None:
            gathered = asyncio.wait_for(gathered, timeout=timeout)  # type: ignore[assignment]

        results = list(await gathered)

        # Emit batch_size metric so operators can tune pool sizes and TTLs.
        if self.metrics is not None:
            try:
                observe = getattr(self.metrics, "observe", None)
                if observe is not None:
                    if inspect.iscoroutinefunction(observe):
                        await observe("rbacx_batch_size", float(len(requests)))
                    else:
                        observe("rbacx_batch_size", float(len(requests)))
            except Exception:
                logger.exception("RBACX: metrics.observe(rbacx_batch_size) failed")

        return results

    def evaluate_batch_sync(
        self,
        requests: Sequence[tuple[Subject, Action, Resource, Context | None]],
        *,
        explain: bool = False,
        timeout: float | None = None,
    ) -> list[Decision]:
        """Synchronous wrapper for :meth:`evaluate_batch_async`.

        Uses the same loop-detection strategy as :meth:`evaluate_sync`: runs
        directly via :func:`asyncio.run` when no event loop is active, or
        submits to the class-level :class:`~concurrent.futures.ThreadPoolExecutor`
        when called from within a running loop.

        Args:
            requests: sequence of ``(subject, action, resource, context)``
                tuples.  *context* may be ``None``.
            explain: when ``True``, populate :attr:`Decision.trace` on every
                returned :class:`Decision`.
            timeout: optional wall-clock deadline in seconds passed through to
                :meth:`evaluate_batch_async`.  ``None`` means no deadline.

        Returns:
            List of :class:`Decision` objects, one per request, preserving
            input order.

        Raises:
            asyncio.TimeoutError: when *timeout* is set and the batch does not
                complete within the allotted time.
        """
        if not requests:
            return []

        try:
            asyncio.get_running_loop()
            loop_running = True
        except RuntimeError:
            loop_running = False

        if not loop_running:
            return asyncio.run(
                self.evaluate_batch_async(requests, explain=explain, timeout=timeout)
            )

        def _runner() -> list[Decision]:
            return asyncio.run(
                self.evaluate_batch_async(requests, explain=explain, timeout=timeout)
            )

        if Guard._executor is None:
            Guard._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="rbacx-sync")
        fut = Guard._executor.submit(_runner)
        return fut.result()

    # convenience

    def is_allowed_sync(
        self, subject: Subject, action: Action, resource: Resource, context: Context | None = None
    ) -> bool:
        d = self.evaluate_sync(subject, action, resource, context)
        return d.allowed

    async def is_allowed_async(
        self, subject: Subject, action: Action, resource: Resource, context: Context | None = None
    ) -> bool:
        d = await self.evaluate_async(subject, action, resource, context)
        return d.allowed

    # ---------------------------------------------------------------- internals

    def _recompute_etag(self) -> None:
        """Recompute ``policy_etag`` and ``_compiled`` atomically under ``_policy_lock``.

        Must be called while the caller already holds ``_policy_lock`` (re-entrant),
        or during ``__init__`` before the instance is shared across threads.
        """
        with self._policy_lock:
            try:
                raw = json.dumps(self._policy, sort_keys=True).encode("utf-8")
                self.policy_etag = hashlib.sha3_256(raw).hexdigest()
            except Exception:
                self.policy_etag = None
            # compile if compiler available
            try:
                self._compiled = (
                    compile_policy(self._policy) if compile_policy is not None else None
                )
            except Exception:
                self._compiled = None
