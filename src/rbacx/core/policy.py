import json
import logging
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from typing import Any

from .helpers import resolve_awaitable_in_worker
from .relctx import EVAL_LOOP, REL_CHECKER, REL_LOCAL_CACHE

logger = logging.getLogger("rbacx.policy")

Effect = str  # "permit" | "deny"


class ConditionTypeError(Exception):
    """Raised when a condition compares incompatible types."""


class ConditionDepthError(Exception):
    """Raised when a condition tree exceeds the maximum nesting depth.

    This is a security guard against DoS via deeply nested ``and``/``or``/``not``
    chains in policies loaded from untrusted external sources (HTTP, S3, etc.).
    The engine treats this as a failed condition (fail-closed) and records
    ``reason = "condition_depth_exceeded"`` in the decision.
    """


# DSL condition operators. ``attr`` belongs only to operands, not condition nodes.
_CONDITION_OPERATORS = frozenset(
    {
        "rel",
        "==",
        "!=",
        ">",
        "<",
        ">=",
        "<=",
        "contains",
        "in",
        "hasAll",
        "hasAny",
        "startsWith",
        "endsWith",
        "before",
        "after",
        "between",
        "and",
        "or",
        "not",
    }
)


#: Maximum nesting depth for ``and`` / ``or`` / ``not`` condition trees.
#: Legitimate policies rarely exceed 5–10 levels; 50 is generous while
#: remaining well below the Python recursion limit (~499 for this call stack).
MAX_CONDITION_DEPTH: int = 50

# Distinguish an absent attribute from an explicitly stored None.
_MISSING = object()


# ------------------------------- helpers ---------------------------------


def match_actions(rule: dict[str, Any], action: str) -> bool:
    acts_raw = rule.get("actions")
    if not isinstance(acts_raw, Iterable):
        return False
    acts = [a for a in acts_raw if isinstance(a, str)]
    return action in acts or "*" in acts


def _is_strict(env: dict[str, Any]) -> bool:
    """Check if strict types mode is enabled via env flag."""
    try:
        return bool(env.get("__strict_types__"))
    except Exception:
        return False


def _strict_equal(a: Any, b: Any) -> bool:
    """Strict equality requires identical runtime types, unlike Python ``==``.

    This is especially important for ``bool`` (a subclass of ``int``) and
    ``int``/``float`` values with the same numeric value.
    """
    return type(a) is type(b) and a == b


def resource_definition_valid(rdef: Any) -> bool:
    """Reject malformed resource constraints rather than treating them as wildcards.

    ``attrs`` is canonical; ``attributes`` is a supported legacy alias.  A
    policy must not supply both spellings because either can mask the other.
    """
    if not isinstance(rdef, dict):
        return False
    if "attrs" in rdef and "attributes" in rdef:
        return False
    for key in ("attrs", "attributes"):
        if key in rdef and not isinstance(rdef[key], dict):
            return False
    return True


def rule_resources_valid(policy: dict[str, Any]) -> bool:
    """Validate all declared rule resources *before* rule matching or filtering.

    Missing ``resource`` remains an intentional legacy wildcard; an explicit
    malformed definition does not.  This preflight is required by both the
    interpreter and compiler to prevent a malformed later rule from being
    hidden by an earlier permit or action-filtering optimization.
    """
    rules = policy.get("rules")
    if not isinstance(rules, list):
        return True
    for rule in rules:
        if not isinstance(rule, dict):
            return False
        if "resource" in rule and not resource_definition_valid(rule["resource"]):
            return False
    return True


def match_resource(rdef: dict[str, Any], resource: dict[str, Any], *, strict: bool = False) -> bool:
    if not resource_definition_valid(rdef):
        return False
    if not rdef:
        return True

    r_type = rdef.get("type")
    r_id = rdef.get("id")
    r_attrs = rdef["attrs"] if "attrs" in rdef else rdef.get("attributes", {})

    res_type = resource.get("type")
    res_id = resource.get("id")

    # type check
    if r_type is not None:
        allowed: Sequence[Any]
        if isinstance(r_type, str):
            allowed = [r_type]
        elif isinstance(r_type, list):
            allowed = list(r_type)
        else:
            allowed = [r_type]
        if "*" not in {str(x) for x in allowed}:
            if strict:
                # STRICT: no string coercion; require exact string match on type
                if not isinstance(res_type, str) or not all(isinstance(x, str) for x in allowed):
                    return False
                if res_type not in set(allowed):
                    return False
            else:
                if res_type is None or str(res_type) not in {str(x) for x in allowed}:
                    return False

    # id check
    if r_id is not None:
        if strict:
            if res_id is None or not _strict_equal(res_id, r_id):
                return False
        else:
            if res_id is None or str(res_id) != str(r_id):
                return False

    # attributes shallow equality / containment
    if r_attrs:
        # An explicitly malformed canonical request field may not fall back
        # to the legacy alias and bypass a required attribute constraint.
        res_attrs = resource["attrs"] if "attrs" in resource else resource.get("attributes", {})
        if not isinstance(res_attrs, dict):
            return False
        for k, v in r_attrs.items():
            if k not in res_attrs:
                return False
            rv = res_attrs.get(k)
            if isinstance(v, list):
                # treat as "one-of"
                if strict:  # STRICT: no coercion; membership by exact equality
                    if not any(_strict_equal(rv, x) for x in v):
                        return False
                else:
                    if str(rv) not in {str(x) for x in v}:
                        return False
            else:
                if strict:  # STRICT: exact equality without str()
                    if not _strict_equal(rv, v):
                        return False
                else:
                    if str(rv) != str(v):
                        return False
    return True


def resolve(token: Any, env: dict[str, Any], *, missing: Any = None) -> Any:
    """Resolve an ``{"attr": "a.b.c"}`` lookup.

    Missing paths return ``None`` by default for backward compatibility. A
    caller can supply a private sentinel to distinguish absent attributes from
    explicitly stored ``None`` (required by the equality operators).
    """
    if isinstance(token, dict) and "attr" in token:
        path = str(token["attr"]).split(".")
        cur: Any = env
        for p in path:
            if isinstance(cur, dict):
                cur = cur.get(p, missing)
            else:
                cur = getattr(cur, p, missing)
            if cur is missing:
                return missing
        return cur
    return token


def _comparison_values(a: Any, b: Any, env: dict[str, Any], *, strict: bool) -> tuple[Any, Any]:
    """Reject absent/null operands and type mismatches before == or !=.

    In particular, ``not (missing == value)`` must not turn an invalid
    comparison into an authorization grant.
    """
    left = resolve(a, env, missing=_MISSING)
    right = resolve(b, env, missing=_MISSING)
    if left is _MISSING or right is _MISSING or left is None or right is None:
        raise ConditionTypeError("condition_type_mismatch")
    if strict and type(left) is not type(right):
        raise ConditionTypeError("condition_type_mismatch")
    return left, right


def _canon_subject(env: dict[str, Any], override: Any = None) -> str:
    if override is not None:
        val = resolve(override, env)
        if isinstance(val, str):
            return val if ":" in val else f"user:{val}"
    sid = env.get("subject", {}).get("id")
    return f"user:{sid}" if sid is not None else "user:"


def _canon_resource(env: dict[str, Any], override: Any = None) -> str:
    if override is not None:
        val = resolve(override, env)
        if isinstance(val, str):
            if ":" in val:
                return val
            rtype = env.get("resource", {}).get("type") or "object"
            return f"{rtype}:{val}"
    r = env.get("resource", {}) or {}
    rtype = r.get("type") or "object"
    rid = r.get("id")
    return f"{rtype}:{rid}" if rid is not None else f"{rtype}:"


def _ctx_hash(ctx: dict[str, Any] | None) -> str:
    if not ctx:
        return ""
    try:
        return json.dumps(ctx, sort_keys=True, separators=(",", ":"), default=str)
    except Exception:
        return repr(ctx)


def _ensure_numeric_strict(a: Any, b: Any) -> tuple[float, float]:
    """Ensure both values are numeric (int/float). No string coercion."""
    if isinstance(a, bool) or isinstance(b, bool):
        # bool is subclass of int; exclude explicitly for policy semantics
        raise ConditionTypeError("condition_type_mismatch")
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return float(a), float(b)
    raise ConditionTypeError("condition_type_mismatch")


def _ensure_str(a: Any, b: Any) -> tuple[str, str]:
    if not isinstance(a, str) or not isinstance(b, str):
        raise ConditionTypeError("condition_type_mismatch")
    return a, b


def _parse_dt(x: Any, strict: bool | None = None) -> datetime:
    """Parse to timezone-aware datetime (UTC).
    In strict mode (strict=True): accept only datetime with tzinfo (no implicit coercions).
    In lax mode (strict is False/None): accept datetime/epoch/ISO-8601 string.
    """
    if strict:
        if isinstance(x, datetime) and x.tzinfo is not None:
            return x
        raise ConditionTypeError("condition_type_mismatch")

    # --- legacy lax behavior (backward compatible) ---
    if isinstance(x, datetime):
        return x if x.tzinfo is not None else x.replace(tzinfo=timezone.utc)
    if isinstance(x, (int, float)):
        return datetime.fromtimestamp(float(x), tz=timezone.utc)
    if isinstance(x, str):
        try:
            dt = datetime.fromisoformat(x.replace("Z", "+00:00"))
        except Exception as e:  # noqa: BLE001
            raise ConditionTypeError("condition_type_mismatch") from e
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    raise ConditionTypeError("condition_type_mismatch")


def _parse_time_operand(expr: Any, env: dict[str, Any], *, strict: bool) -> datetime:
    """Interpret literal policy timestamps without coercing request attributes.

    A policy expressed as JSON can only contain timestamp *strings*, not
    datetime objects. In strict mode only explicit ISO-8601 policy literals
    with timezone information may be parsed. Values resolved from ``attr``
    must already be aware datetime objects. The lax path is unchanged.
    """
    if strict and isinstance(expr, str):
        try:
            value = datetime.fromisoformat(expr.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ConditionTypeError("condition_type_mismatch") from exc
        if value.tzinfo is None:
            raise ConditionTypeError("condition_type_mismatch")
        return value
    return _parse_dt(resolve(expr, env), strict=strict)


def _as_collection(x: Any) -> Sequence[Any]:
    if isinstance(x, (list, tuple, set, frozenset)):
        return list(x)
    raise ConditionTypeError("condition_type_mismatch")


def condition_operators_valid(condition: Any) -> bool:
    """Check condition operator names, including unreachable nested expressions.

    This is deliberately an iterative structural preflight: an earlier
    ``or`` success, an earlier permit, or compiler rule filtering must not
    hide an unknown operator. Non-mapping literals retain legacy semantics.
    """
    pending = [condition]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        identity = id(current)
        if identity in seen:
            continue
        seen.add(identity)
        if len(current) != 1:
            return False
        operator = next(iter(current))
        if operator not in _CONDITION_OPERATORS:
            return False
        value = current[operator]
        if operator in ("and", "or"):
            if not isinstance(value, (list, tuple)):
                return False
            pending.extend(value)
        elif operator == "not":
            pending.append(value)
    return True


def rule_conditions_valid(policy: dict[str, Any]) -> bool:
    """Reject unsupported condition operators in every rule of a policy."""
    rules = policy.get("rules")
    if not isinstance(rules, list):
        return True
    for rule in rules:
        if not isinstance(rule, dict):
            return False
        condition = rule.get("condition")
        if condition is not None and not condition_operators_valid(condition):
            return False
    return True


# ------------------------------- conditions -------------------------------


def eval_condition(cond: Any, env: dict[str, Any], _depth: int = 0) -> bool:
    """Evaluate condition dict safely.

    Raises ``ConditionTypeError`` on type mismatches and
    ``ConditionDepthError`` when the ``and``/``or``/``not`` nesting exceeds
    ``MAX_CONDITION_DEPTH`` (default 50).  The depth guard prevents a
    maliciously crafted policy loaded from an external source (HTTP, S3, …)
    from triggering a Python ``RecursionError`` and crashing the process.

    ``_depth`` is an internal parameter — callers must not pass it.
    """
    if _depth > MAX_CONDITION_DEPTH:
        raise ConditionDepthError(
            f"condition tree exceeds maximum nesting depth ({MAX_CONDITION_DEPTH})"
        )
    if not isinstance(cond, dict):
        return bool(cond)

    # An unrecognised operator used to return False; ``not`` then turned it
    # into True. Reject malformed or ambiguous operator dictionaries outright.
    if len(cond) != 1:
        raise ConditionTypeError("unknown_condition_operator")
    strict = _is_strict(env)  # STRICT: read once per condition tree

    # ReBAC: relation check
    if "rel" in cond:
        expr = cond["rel"]
        subject_str: str
        resource_str: str
        local_ctx: dict[str, Any] | None = None

        if isinstance(expr, str):
            relation = expr
            subject_str = _canon_subject(env)
            resource_str = _canon_resource(env)
        elif isinstance(expr, dict):
            relation = str(expr.get("relation") or "")
            subject_str = _canon_subject(env, expr.get("subject"))
            resource_str = _canon_resource(env, expr.get("resource"))
            local_ctx = expr.get("ctx")
        else:
            return False
        if not relation:
            return False

        # Caveats/conditions
        env_ctx = env.get("context") or {}
        rebac_ctx = dict(env_ctx.get("_rebac") or {})
        if local_ctx:
            rebac_ctx.update(dict(local_ctx))

        checker = REL_CHECKER.get()
        if checker is None:
            return False  # fail-closed

        cache = REL_LOCAL_CACHE.get()
        key = (subject_str, relation, resource_str, _ctx_hash(rebac_ctx))
        if isinstance(cache, dict) and key in cache:
            return bool(cache[key])

        try:
            res = checker.check(subject_str, relation, resource_str, context=rebac_ctx)

            # If provider returned an awaitable, resolve it via captured loop (engine sets EVAL_LOOP)
            loop = EVAL_LOOP.get()
            if loop is not None:
                res = resolve_awaitable_in_worker(res, loop, timeout=5.0)

            allowed_bool = bool(res)
        except Exception as exc:
            logger.warning(
                "ReBAC check() failed for (%s, %s, %s): %s",
                subject_str,
                relation,
                resource_str,
                exc,
                exc_info=True,
            )
            allowed_bool = False

        if isinstance(cache, dict):
            cache[key] = allowed_bool
        return allowed_bool

    if "==" in cond:
        a, b = cond["=="]
        left, right = _comparison_values(a, b, env, strict=strict)
        return left == right
    if "!=" in cond:
        a, b = cond["!="]
        left, right = _comparison_values(a, b, env, strict=strict)
        return left != right

    if ">" in cond:
        a, b = cond[">"]
        n1, n2 = _ensure_numeric_strict(resolve(a, env), resolve(b, env))
        return n1 > n2
    if "<" in cond:
        a, b = cond["<"]
        n1, n2 = _ensure_numeric_strict(resolve(a, env), resolve(b, env))
        return n1 < n2
    if ">=" in cond:
        a, b = cond[">="]
        n1, n2 = _ensure_numeric_strict(resolve(a, env), resolve(b, env))
        return n1 >= n2
    if "<=" in cond:
        a, b = cond["<="]
        n1, n2 = _ensure_numeric_strict(resolve(a, env), resolve(b, env))
        return n1 <= n2

    if "contains" in cond:
        a, b = cond["contains"]
        x1, x2 = resolve(a, env), resolve(b, env)
        if isinstance(x1, (list, tuple, set, frozenset)):
            return x2 in x1
        if isinstance(x1, str) and isinstance(x2, str):
            return x2 in x1
        raise ConditionTypeError("condition_type_mismatch")

    if "in" in cond:
        a, b = cond["in"]
        x1, x2 = resolve(a, env), resolve(b, env)
        # collections vs collections → overlap; otherwise standard membership
        if isinstance(x1, (list, tuple, set, frozenset)) and isinstance(
            x2, (list, tuple, set, frozenset)
        ):
            return any(val in x1 for val in x2)
        if isinstance(x2, (list, tuple, set, frozenset)):
            return x1 in x2
        if isinstance(x1, (list, tuple, set, frozenset)):
            return x2 in x1
        if isinstance(x1, str) and isinstance(x2, str):
            return x1 in x2
        raise ConditionTypeError("condition_type_mismatch")

    if "hasAll" in cond:
        a, b = cond["hasAll"]
        col = _as_collection(resolve(a, env))
        needed = _as_collection(resolve(b, env))
        return all(x in col for x in needed)

    if "hasAny" in cond:
        a, b = cond["hasAny"]
        col = _as_collection(resolve(a, env))
        options = _as_collection(resolve(b, env))
        return any(x in col for x in options)

    if "startsWith" in cond:
        a, b = cond["startsWith"]
        s1, s2 = _ensure_str(resolve(a, env), resolve(b, env))
        return s1.startswith(s2)

    if "endsWith" in cond:
        a, b = cond["endsWith"]
        s1, s2 = _ensure_str(resolve(a, env), resolve(b, env))
        return s1.endswith(s2)

    if "before" in cond:
        a, b = cond["before"]
        d1 = _parse_time_operand(a, env, strict=strict)
        d2 = _parse_time_operand(b, env, strict=strict)
        return d1 < d2

    if "after" in cond:
        a, b = cond["after"]
        d1 = _parse_time_operand(a, env, strict=strict)
        d2 = _parse_time_operand(b, env, strict=strict)
        return d1 > d2

    if "between" in cond:
        a, rng = cond["between"]
        the_dt = _parse_time_operand(a, env, strict=strict)
        rng_val = resolve(rng, env)
        if isinstance(rng_val, (list, tuple)) and len(rng_val) == 2:
            # A literal policy range may contain timezone-qualified ISO strings.
            # A dynamically resolved range must not launder request strings
            # into trusted policy literals under strict typing.
            if isinstance(rng, (list, tuple)):
                start = _parse_time_operand(rng[0], env, strict=strict)
                end = _parse_time_operand(rng[1], env, strict=strict)
            else:
                start = _parse_dt(rng_val[0], strict=strict)
                end = _parse_dt(rng_val[1], strict=strict)
            return start <= the_dt <= end
        raise ConditionTypeError("condition_type_mismatch")

    if "and" in cond:
        subs = cond["and"]
        if not isinstance(subs, Iterable):
            raise ConditionTypeError("condition_type_mismatch")
        if _depth == 0 and not condition_operators_valid(cond):
            raise ConditionTypeError("unknown_condition_operator")
        return all(eval_condition(c, env, _depth + 1) for c in subs)
    if "or" in cond:
        subs = cond["or"]
        if not isinstance(subs, Iterable):
            raise ConditionTypeError("condition_type_mismatch")
        if _depth == 0 and not condition_operators_valid(cond):
            raise ConditionTypeError("unknown_condition_operator")
        return any(eval_condition(c, env, _depth + 1) for c in subs)
    if "not" in cond:
        if _depth == 0 and not condition_operators_valid(cond):
            raise ConditionTypeError("unknown_condition_operator")
        return not eval_condition(cond["not"], env, _depth + 1)

    raise ConditionTypeError("unknown_condition_operator")


# ------------------------------- evaluation -------------------------------


def rule_effects_valid(policy: dict[str, Any]) -> bool:
    """Check every declared rule effect before any rule may grant access.

    An invalid rule poisons the whole policy, even if its action would not
    match the current request. A compiled policy must use the same semantics
    as the interpreter, which otherwise might filter the bad rule out.
    """
    rules = policy.get("rules")
    if not isinstance(rules, list):
        return True  # Non-list rules are handled as no-match by evaluate().
    for rule in rules:
        if not isinstance(rule, dict):
            return False
        effect = rule.get("effect")
        if not isinstance(effect, str) or effect.lower() not in ("permit", "deny"):
            return False
    return True


def _deny_http_challenge(obligations: Any, env: dict[str, Any]) -> str | None:
    """Extract a pure authentication hint from a *matched* deny rule.

    This is metadata, not execution of deny obligations. No user-provided
    handler or custom obligation checker is invoked for denied decisions.
    Only ``http_challenge`` with explicit ``on: deny`` is recognised.
    """
    if not isinstance(obligations, list):
        return None
    for ob in obligations:
        if not isinstance(ob, dict):
            continue
        if ob.get("on") != "deny" or ob.get("type") != "http_challenge":
            continue
        condition = ob.get("condition")
        if condition is not None:
            try:
                if not eval_condition(condition, env):
                    continue
            except (ConditionTypeError, ConditionDepthError):
                # The policy already denies. Malformed challenge metadata may
                # not turn that deny into an access grant or a false challenge.
                continue
        attrs = ob.get("attrs")
        scheme = str(attrs.get("scheme", "")).lower() if isinstance(attrs, dict) else ""
        return f"http_{scheme}" if scheme in {"basic", "bearer", "digest"} else "http_auth"
    return None


def evaluate(
    policy: dict[str, Any],
    env: dict[str, Any],
    *,
    algorithm: str | None = None,
) -> dict[str, Any]:
    # Default algorithm: deny-overrides (conservative)
    algo = (algorithm or policy.get("algorithm") or "deny-overrides").lower()

    decision: Effect = "deny"
    reason = "no_match"
    last_rule_id: str | None = None
    obligations: list[dict[str, Any]] = []

    any_permit = False
    any_deny = False
    permit_rule_id: str | None = None
    deny_rule_id: str | None = None
    permit_obligations: list[dict[str, Any]] = []
    deny_rule_obligations: Any = []

    # Trace: only allocate when explain mode is active (zero cost otherwise).
    collect_trace: bool = bool(env.get("__explain__"))
    trace: list[dict[str, Any]] | None = [] if collect_trace else None

    # Validate the *entire* policy before matching or short-circuiting.
    # Missing/invalid effects must never become an implicit permit.
    if not rule_effects_valid(policy):
        return {
            "decision": "deny",
            "reason": "invalid_effect",
            "rule_id": None,
            "last_rule_id": None,
            "obligations": [],
            "trace": trace,
        }

    if not rule_resources_valid(policy):
        return {
            "decision": "deny",
            "reason": "invalid_resource",
            "rule_id": None,
            "last_rule_id": None,
            "obligations": [],
            "trace": trace,
        }

    if not rule_conditions_valid(policy):
        return {
            "decision": "deny",
            "reason": "invalid_condition",
            "rule_id": None,
            "last_rule_id": None,
            "obligations": [],
            "trace": trace,
        }

    rules = policy.get("rules") or []
    if not isinstance(rules, list):
        return {
            "decision": decision,
            "reason": reason,
            "rule_id": last_rule_id,
            "last_rule_id": last_rule_id,
            "obligations": obligations,
            "trace": trace,
        }

    for rule in rules:
        rid = rule.get("id") or ""
        rule_effect: Effect = rule["effect"].lower()

        if not match_actions(rule, env.get("action") or ""):
            reason = "action_mismatch"
            if collect_trace:
                trace.append(  # type: ignore[union-attr]
                    {
                        "rule_id": rid,
                        "effect": rule_effect,
                        "matched": False,
                        "skip_reason": "action_mismatch",
                    }
                )
            continue
        rdef = rule.get("resource") or {}
        if not match_resource(rdef, env.get("resource") or {}, strict=_is_strict(env)):
            reason = "resource_mismatch"
            if collect_trace:
                trace.append(  # type: ignore[union-attr]
                    {
                        "rule_id": rid,
                        "effect": rule_effect,
                        "matched": False,
                        "skip_reason": "resource_mismatch",
                    }
                )
            continue

        # Roles shorthand: {"roles": ["admin", "editor"]} expands to a
        # hasAny condition on subject.roles and is combined with any explicit
        # "condition" via AND.  Both checks must pass for the rule to match.
        #
        # When "roles" and "condition" both constrain subject.roles the engine
        # takes the AND — which is the intersection (most restrictive).  This
        # is intentional and fail-closed: the result may be narrower than the
        # author intended.  Use `rbacx lint` to detect ROLES_CONDITION_OVERLAP.
        roles_shorthand = rule.get("roles")
        explicit_cond = rule.get("condition")
        if roles_shorthand and isinstance(roles_shorthand, list):
            roles_cond: dict[str, Any] = {
                "hasAny": [{"attr": "subject.roles"}, list(roles_shorthand)]
            }
            if explicit_cond is not None:
                cond: Any = {"and": [roles_cond, explicit_cond]}
            else:
                cond = roles_cond
        else:
            cond = explicit_cond
        if cond is not None:
            try:
                if not eval_condition(cond, env):
                    reason = "condition_mismatch"
                    if collect_trace:
                        trace.append(  # type: ignore[union-attr]
                            {
                                "rule_id": rid,
                                "effect": rule_effect,
                                "matched": False,
                                "skip_reason": "condition_mismatch",
                            }
                        )
                    continue
            except ConditionDepthError:
                logger.warning(
                    "RBACX: condition depth limit exceeded in rule %r; "
                    "treating as condition mismatch (fail-closed)",
                    rid,
                )
                reason = "condition_depth_exceeded"
                if collect_trace:
                    trace.append(  # type: ignore[union-attr]
                        {
                            "rule_id": rid,
                            "effect": rule_effect,
                            "matched": False,
                            "skip_reason": "condition_depth_exceeded",
                        }
                    )
                continue
            except ConditionTypeError:
                reason = "condition_type_mismatch"
                if collect_trace:
                    trace.append(  # type: ignore[union-attr]
                        {
                            "rule_id": rid,
                            "effect": rule_effect,
                            "matched": False,
                            "skip_reason": "condition_type_mismatch",
                        }
                    )
                continue

        # Rule matched — record before any break/continue.
        if collect_trace:
            trace.append(  # type: ignore[union-attr]
                {"rule_id": rid, "effect": rule_effect, "matched": True, "skip_reason": None}
            )

        rule_obl = rule.get("obligations") or []
        last_rule_id = rid
        if rule_effect == "deny":
            deny_rule_obligations = rule_obl

        if algo == "first-applicable":
            decision = rule_effect
            obligations = list(rule_obl) if isinstance(rule_obl, list) else []
            reason = "explicit_deny" if rule_effect == "deny" else "matched"
            break

        if rule_effect == "deny":
            any_deny = True
            deny_rule_id = rid
            if algo == "deny-overrides":
                decision = "deny"
                reason = "explicit_deny"
                obligations = list(rule_obl) if isinstance(rule_obl, list) else []
                break
        else:  # permit
            any_permit = True
            permit_rule_id = rid
            permit_obligations = list(rule_obl) if isinstance(rule_obl, list) else []
            if algo == "permit-overrides":
                decision = "permit"
                reason = "matched"
                obligations = permit_obligations
                break

    # If no break happened — finalize per algorithm
    if algo == "deny-overrides":
        if any_deny:
            decision = "deny"
            reason = "explicit_deny"
            last_rule_id = deny_rule_id
            obligations = []
        elif any_permit:
            decision = "permit"
            reason = "matched"
            last_rule_id = permit_rule_id
            obligations = permit_obligations
        else:
            # keep the most informative reason gathered
            decision = "deny"
            obligations = []
    elif algo == "permit-overrides":
        if any_permit:
            decision = "permit"
            reason = "matched"
            last_rule_id = permit_rule_id
            obligations = permit_obligations
        elif any_deny:
            decision = "deny"
            reason = "explicit_deny"
            last_rule_id = deny_rule_id
            obligations = []
        else:
            decision = "deny"
            obligations = []
    else:  # first-applicable already handled; if no match:
        if last_rule_id is None:
            decision = "deny"
            # keep reason gathered during iteration

    # Denied requests cannot carry executable obligations. The only hint
    # permitted from an explicit deny is a pure, machine-readable challenge.
    if decision == "deny":
        obligations = []
    result = {
        "decision": decision,
        "reason": reason,
        "rule_id": last_rule_id,
        "last_rule_id": last_rule_id,
        "obligations": obligations,
        "trace": trace,
    }
    if decision == "deny" and reason == "explicit_deny":
        challenge = _deny_http_challenge(deny_rule_obligations, env)
        if challenge is not None:
            result["challenge"] = challenge
    return result


# Backwards-compatible alias
def decide(policy: dict[str, Any], env: dict[str, Any]) -> dict[str, Any]:
    return evaluate(policy, env)
