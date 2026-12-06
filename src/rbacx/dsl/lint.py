from collections.abc import Iterable
from typing import Any

from ..core.policy import condition_operators_valid, resource_definition_valid

Issue = dict[str, Any]


def _actions(rule: dict[str, Any]) -> tuple[str, ...]:
    """Return normalized action list (only strings)."""
    acts_raw = rule.get("actions")
    if not isinstance(acts_raw, Iterable):
        return tuple()
    acts: list[str] = [a for a in acts_raw if isinstance(a, str)]
    # keep order but drop duplicates while preserving first occurrence
    seen: set[str] = set()
    out: list[str] = []
    for a in acts:
        if a not in seen:
            out.append(a)
            seen.add(a)
    return tuple(out)


def _rtype(rule: dict[str, Any]) -> str | None:
    """Normalize resource.type into a single comparable string or None."""
    r = rule.get("resource") or {}
    if not isinstance(r, dict):
        return None
    t = r.get("type")
    if t is None:
        return None
    if isinstance(t, list):
        vals = [str(x) for x in t if x is not None]
        return ",".join(sorted(vals)) if vals else None
    return str(t)


def _rid(rule: dict[str, Any]) -> str | None:
    r = rule.get("resource") or {}
    if not isinstance(r, dict):
        return None
    rid = r.get("id")
    return None if rid is None else str(rid)


def _rattrs(rule: dict[str, Any]) -> dict[str, Any]:
    r = rule.get("resource") or {}
    if not isinstance(r, dict):
        return {}
    attrs = (
        r.get("attrs") or r.get("attributes") or {}
    )  # canonical key: "attrs" ("attributes" supported for backward compatibility)
    return attrs if isinstance(attrs, dict) else {}


def _is_broad_resource(rule: dict[str, Any]) -> bool:
    """Broad if type is missing or '*'."""
    t = _rtype(rule)
    return t is None or t == "*" or (isinstance(t, str) and t.strip() == "")


def _resource_covers(earlier: dict[str, Any], later: dict[str, Any]) -> bool:
    er = earlier.get("resource") or {}
    lr = later.get("resource") or {}
    if not isinstance(er, dict) or not isinstance(lr, dict):
        return False

    et = er.get("type")
    lt = lr.get("type")
    if et not in (None, "*") and str(et) != str(lt):
        return False

    eid = er.get("id")
    lid = lr.get("id")
    if eid is not None:
        return str(eid) == (None if lid is None else str(lid))

    eattrs = er.get("attrs") or er.get("attributes") or {}
    lattrs = lr.get("attrs") or lr.get("attributes") or {}
    if not isinstance(eattrs, dict) or not isinstance(lattrs, dict):
        return True
    for k, v in eattrs.items():
        if k not in lattrs:
            return False
        if lattrs.get(k) != v:
            return False
    return True


def _first_applicable_unreachable(earlier: dict[str, Any], later: dict[str, Any]) -> bool:
    if (earlier.get("effect") or "permit") != (later.get("effect") or "permit"):
        return False
    a_earlier = set(_actions(earlier))
    a_later = set(_actions(later))
    if not a_later.issubset(a_earlier):
        return False
    return _resource_covers(earlier, later)


def _condition_references_subject_roles(cond: Any) -> bool:
    """Return True if *cond* contains any reference to ``subject.roles``.

    Walks the condition tree looking for ``{"attr": "subject.roles"}`` tokens
    inside ``hasAny``, ``hasAll``, ``==``, ``!=``, ``in``, or ``contains``
    expressions, and recurses into ``and`` / ``or`` / ``not`` subtrees.
    """
    if not isinstance(cond, dict):
        return False
    for op in ("hasAny", "hasAll", "==", "!=", "in", "contains"):
        if op in cond:
            operands = cond[op]
            if isinstance(operands, list):
                for operand in operands:
                    if isinstance(operand, dict) and operand.get("attr") == "subject.roles":
                        return True
    for op in ("and", "or"):
        if op in cond:
            sub = cond[op]
            if isinstance(sub, list):
                if any(_condition_references_subject_roles(c) for c in sub):
                    return True
    if "not" in cond:
        return _condition_references_subject_roles(cond["not"])
    return False


def analyze_policy(
    policy: dict[str, Any], *, require_attrs: dict[str, list[str]] | None = None
) -> list[Issue]:
    """Analyze single policy and return list of issues (dicts with 'code' and fields)."""
    issues: list[Issue] = []

    # config for required attributes per resource type
    req = require_attrs
    if req is None:
        lint_cfg = policy.get("lint") or {}
        req = lint_cfg.get("require_attrs") if isinstance(lint_cfg, dict) else None
    if req is None:
        req = {}

    id_counts: dict[str, int] = {}
    rid_counts: dict[tuple[str | None, str | None], int] = {}

    algorithm = str(policy.get("algorithm") or "deny-overrides").lower()
    rules = policy.get("rules") or []
    if not isinstance(rules, list):
        return issues

    # First pass: local validations
    for idx, rule in enumerate(rules):
        rid = rule.get("id")
        if not isinstance(rid, str) or not rid:
            issues.append({"code": "MISSING_ID", "index": idx})
        else:
            id_counts[rid] = id_counts.get(rid, 0) + 1

        if "resource" in rule and not resource_definition_valid(rule["resource"]):
            issues.append({"code": "INVALID_RESOURCE", "id": rid, "index": idx})

        acts = _actions(rule)
        if len(acts) == 0:
            issues.append({"code": "EMPTY_ACTIONS", "id": rid, "index": idx})

        if _is_broad_resource(rule):
            issues.append({"code": "BROAD_RESOURCE", "id": rid, "index": idx})

        # Warn when "roles" shorthand and "condition" both constrain subject.roles.
        # The engine combines them with AND (intersection), which may be narrower
        # than the author intended.  Recommend removing the redundant constraint.
        roles_shorthand = rule.get("roles")
        explicit_cond = rule.get("condition")
        if (
            roles_shorthand
            and isinstance(roles_shorthand, list)
            and explicit_cond is not None
            and _condition_references_subject_roles(explicit_cond)
        ):
            issues.append(
                {
                    "code": "ROLES_CONDITION_OVERLAP",
                    "id": rid,
                    "index": idx,
                    "message": (
                        "Both 'roles' shorthand and 'condition' constrain subject.roles. "
                        "The engine combines them with AND (intersection), which may be "
                        "narrower than intended. Remove the redundant constraint."
                    ),
                }
            )

        if explicit_cond is not None and not condition_operators_valid(explicit_cond):
            issues.append({"code": "INVALID_CONDITION", "id": rid, "index": idx})

        # Effects must be explicit; never treat an omitted/invalid effect
        # as permit while linting a policy that the engine would reject.
        raw_effect = rule.get("effect")
        effect: str | None
        if not isinstance(raw_effect, str) or raw_effect.lower() not in ("permit", "deny"):
            issues.append({"code": "INVALID_EFFECT", "id": rid, "index": idx})
            effect = None
        else:
            effect = raw_effect.lower()

        # Required attributes apply to PERMIT rules only
        rtype = _rtype(rule)
        if effect == "permit" and rtype and rtype in req:
            attrs = _rattrs(rule)
            missing = [a for a in req[rtype] if a not in attrs]
            if missing:
                issues.append(
                    {"code": "REQUIRED_ATTRS", "id": rid, "index": idx, "missing": missing}
                )

        # Duplicate resource id per (type, id)
        r_id = _rid(rule)
        key = (rtype, r_id)
        rid_counts[key] = rid_counts.get(key, 0) + 1

    for rule_id, c in id_counts.items():
        if c > 1:
            issues.append({"code": "DUPLICATE_ID", "id": rule_id})

    for key, c in rid_counts.items():
        rtype, resid = key
        if resid is not None and c > 1:
            issues.append(
                {"code": "DUPLICATE_RESOURCE_ID", "resource_type": rtype, "resource_id": resid}
            )

    # Second pass: cross-rule relationships
    if algorithm == "first-applicable":
        for later_idx in range(1, len(rules)):
            later = rules[later_idx]
            for earlier_idx in range(0, later_idx):
                earlier = rules[earlier_idx]
                if _first_applicable_unreachable(earlier, later):
                    issues.append(
                        {
                            "code": "POTENTIALLY_UNREACHABLE",
                            "later_id": later.get("id"),
                            "earlier_id": earlier.get("id"),
                            "later_index": later_idx,
                            "earlier_index": earlier_idx,
                        }
                    )
                    break

    # Deny overrides overlaps
    if algorithm == "deny-overrides":
        for earlier_idx, earlier in enumerate(rules):
            if (earlier.get("effect") or "permit") != "deny":
                continue
            for later_idx in range(earlier_idx + 1, len(rules)):
                later = rules[later_idx]
                if _resource_covers(earlier, later):
                    if set(_actions(earlier)) & set(_actions(later)):
                        issues.append(
                            {
                                "code": "OVERLAPPED_BY_DENY",
                                "later_id": later.get("id"),
                                "earlier_id": earlier.get("id"),
                                "later_index": later_idx,
                                "earlier_index": earlier_idx,
                            }
                        )
                        break

    return issues


def analyze_policyset(
    policyset: dict[str, Any], *, require_attrs: dict[str, list[str]] | None = None
) -> list[Issue]:
    """Analyze a policy set; returns flat list with 'policy_index' for each issue."""
    issues: list[Issue] = []
    for pidx, pol in enumerate(policyset.get("policies") or []):
        sub = analyze_policy(pol, require_attrs=require_attrs)
        for it in sub:
            it = dict(it)
            it["policy_index"] = pidx
            issues.append(it)
    return issues


__all__ = ["analyze_policy", "analyze_policyset"]
