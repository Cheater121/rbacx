from typing import Any

from .policy import (
    evaluate as evaluate_policy,
)
from .policy import (
    rule_conditions_valid,
    rule_effects_valid,
    rule_resources_valid,
)

_VALID_ALGORITHMS = frozenset({"deny-overrides", "permit-overrides", "first-applicable"})


def _algorithms_supported(policyset: dict[str, Any]) -> bool:
    """Check every policy in the tree before a combining algorithm can short-circuit.

    A malformed nested algorithm must not be hidden by an earlier permit in a
    ``permit-overrides`` or ``first-applicable`` policy set.  Traversal is
    iterative so checking an unusually deep policy tree does not recurse.
    """
    pending = [policyset]
    seen: set[int] = set()
    while pending:
        node = pending.pop()
        identity = id(node)
        if identity in seen:
            continue
        seen.add(identity)

        algorithm = node.get("algorithm", "deny-overrides")
        if not isinstance(algorithm, str) or algorithm.lower() not in _VALID_ALGORITHMS:
            return False

        children = node.get("policies")
        if isinstance(children, list):
            pending.extend(child for child in children if isinstance(child, dict))
    return True


def _rule_effects_supported(policyset: dict[str, Any]) -> bool:
    """Preflight every nested rule before combining algorithms can short-circuit."""
    pending = [policyset]
    seen: set[int] = set()
    while pending:
        node = pending.pop()
        identity = id(node)
        if identity in seen:
            continue
        seen.add(identity)
        if not rule_effects_valid(node):
            return False
        children = node.get("policies")
        if isinstance(children, list):
            pending.extend(child for child in children if isinstance(child, dict))
    return True


def _rule_resources_supported(policyset: dict[str, Any]) -> bool:
    """Preflight resource selectors in every nested policy before short-circuiting."""
    pending = [policyset]
    seen: set[int] = set()
    while pending:
        node = pending.pop()
        identity = id(node)
        if identity in seen:
            continue
        seen.add(identity)
        if not rule_resources_valid(node):
            return False
        children = node.get("policies")
        if isinstance(children, list):
            pending.extend(child for child in children if isinstance(child, dict))
    return True


def _rule_conditions_supported(policyset: dict[str, Any]) -> bool:
    """Preflight condition operators across nested policies, before a permit."""
    pending = [policyset]
    seen: set[int] = set()
    while pending:
        node = pending.pop()
        identity = id(node)
        if identity in seen:
            continue
        seen.add(identity)
        if not rule_conditions_valid(node):
            return False
        children = node.get("policies")
        if isinstance(children, list):
            pending.extend(child for child in children if isinstance(child, dict))
    return True


def _decide_single(obj: dict[str, Any], env: dict[str, Any]) -> dict[str, Any]:
    """Decide for a single policy or nested policy set."""
    if "policies" in obj:
        return decide(obj, env)
    return evaluate_policy(obj, env)


def _is_applicable(result: dict[str, Any]) -> bool:
    """A policy is applicable only if a concrete rule matched (has rule_id)."""
    rid = result.get("last_rule_id") or result.get("rule_id")
    return isinstance(rid, str) and rid != ""


def _merge_traces(
    existing: list[dict[str, Any]] | None,
    result: dict[str, Any],
) -> list[dict[str, Any]] | None:
    """Append trace entries from *result* into *existing*, return updated list.

    Returns ``None`` when trace collection is inactive (existing is None).
    Entries from *result* that are already plain dicts are appended as-is.
    """
    if existing is None:
        return None
    child_trace = result.get("trace")
    if isinstance(child_trace, list):
        existing.extend(child_trace)
    return existing


def decide(policyset: dict[str, Any], env: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a policy set with combining algorithm over its child policies."""
    # Validate algorithms across the entire tree *before* evaluating children:
    # otherwise a permit may short-circuit before a malformed nested policy.
    if not _algorithms_supported(policyset):
        return {
            "decision": "deny",
            "reason": "invalid_algorithm",
            "rule_id": None,
            "last_rule_id": None,
            "policy_id": None,
            "obligations": [],
            "trace": [] if env.get("__explain__") else None,
        }

    # Fail closed for a missing/malformed effect anywhere in the tree. An
    # earlier permit must not conceal a malformed later child.
    if not _rule_effects_supported(policyset):
        return {
            "decision": "deny",
            "reason": "invalid_effect",
            "rule_id": None,
            "last_rule_id": None,
            "policy_id": None,
            "obligations": [],
            "trace": [] if env.get("__explain__") else None,
        }

    if not _rule_resources_supported(policyset):
        return {
            "decision": "deny",
            "reason": "invalid_resource",
            "rule_id": None,
            "last_rule_id": None,
            "policy_id": None,
            "obligations": [],
            "trace": [] if env.get("__explain__") else None,
        }

    if not _rule_conditions_supported(policyset):
        return {
            "decision": "deny",
            "reason": "invalid_condition",
            "rule_id": None,
            "last_rule_id": None,
            "policy_id": None,
            "obligations": [],
            "trace": [] if env.get("__explain__") else None,
        }

    algo = policyset.get("algorithm", "deny-overrides").lower()
    policies = policyset.get("policies") or []

    # Trace: only allocate when explain mode is active.
    collect_trace: bool = bool(env.get("__explain__"))
    trace: list[dict[str, Any]] | None = [] if collect_trace else None

    if not isinstance(policies, list):
        return {
            "decision": "deny",
            "reason": "no_match",
            "rule_id": None,
            "last_rule_id": None,
            "policy_id": None,
            "obligations": [],
            "trace": trace,
        }

    any_permit: bool = False
    any_deny: bool = False

    first_applicable_result: dict[str, Any] | None = None
    first_applicable_pid: str | None = None

    permit_result: dict[str, Any] | None = None
    permit_pid: str | None = None

    deny_result: dict[str, Any] | None = None
    deny_pid: str | None = None

    last_rule_id: str | None = None

    for pol in policies:
        pid = pol.get("id")
        res = _decide_single(pol, env)

        # Accumulate trace from this child policy regardless of applicability.
        trace = _merge_traces(trace, res)

        rid = res.get("last_rule_id") or res.get("rule_id")
        if isinstance(rid, str) and rid:
            last_rule_id = rid

        if not _is_applicable(res):
            continue

        decision = str(res.get("decision") or "")
        if algo == "first-applicable":
            first_applicable_result = res
            first_applicable_pid = pid
            break

        if decision == "deny":
            any_deny = True
            if deny_result is None:
                deny_result = res
                deny_pid = pid
            if algo == "deny-overrides":
                break
        elif decision == "permit":
            any_permit = True
            if permit_result is None:
                permit_result = res
                permit_pid = pid
            if algo == "permit-overrides":
                break
        else:
            continue

    if algo == "first-applicable":
        if first_applicable_result is not None:
            out = dict(first_applicable_result)
            out["policy_id"] = first_applicable_pid
            out["trace"] = trace
            return out
        return {
            "decision": "deny",
            "reason": "no_match",
            "rule_id": None,
            "last_rule_id": last_rule_id,
            "policy_id": None,
            "obligations": [],
            "trace": trace,
        }

    if algo == "deny-overrides":
        if any_deny and deny_result is not None:
            out = {
                "decision": "deny",
                "reason": "explicit_deny",
                "rule_id": deny_result.get("last_rule_id") or deny_result.get("rule_id"),
                "last_rule_id": deny_result.get("last_rule_id") or deny_result.get("rule_id"),
                "policy_id": deny_pid,
                "obligations": [],
                "trace": trace,
            }
            if deny_result.get("challenge") is not None:
                out["challenge"] = deny_result["challenge"]
            return out
        if any_permit and permit_result is not None:
            out = dict(permit_result)
            out["policy_id"] = permit_pid
            out["reason"] = out.get("reason") or "matched"
            out["trace"] = trace
            return out
        return {
            "decision": "deny",
            "reason": "no_match",
            "rule_id": None,
            "last_rule_id": last_rule_id,
            "policy_id": None,
            "obligations": [],
            "trace": trace,
        }

    # permit-overrides
    if any_permit and permit_result is not None:
        out = dict(permit_result)
        out["policy_id"] = permit_pid
        out["reason"] = out.get("reason") or "matched"
        out["trace"] = trace
        return out
    if any_deny and deny_result is not None:
        out = {
            "decision": "deny",
            "reason": "explicit_deny",
            "rule_id": deny_result.get("last_rule_id") or deny_result.get("rule_id"),
            "last_rule_id": deny_result.get("last_rule_id") or deny_result.get("rule_id"),
            "policy_id": deny_pid,
            "obligations": [],
            "trace": trace,
        }
        if deny_result.get("challenge") is not None:
            out["challenge"] = deny_result["challenge"]
        return out

    return {
        "decision": "deny",
        "reason": "no_match",
        "rule_id": None,
        "last_rule_id": last_rule_id,
        "policy_id": None,
        "obligations": [],
        "trace": trace,
    }


__all__ = ["decide"]
