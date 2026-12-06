"""S01/S07: regression tests for absent attributes and strict equality."""

from types import SimpleNamespace

import pytest

from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject
from rbacx.core.policy import ConditionTypeError, eval_condition, match_resource, resolve

TENANT_RULE = {
    "algorithm": "deny-overrides",
    "rules": [
        {
            "id": "same-tenant",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "doc"},
            "condition": {
                "==": [
                    {"attr": "subject.attrs.tenant_id"},
                    {"attr": "resource.attrs.tenant_id"},
                ]
            },
        }
    ],
}


def _decision(guard: Guard, subject_tenant, resource_tenant, *, explain=False):
    subject = Subject("u1", attrs=subject_tenant)
    resource = Resource("doc", "d1", attrs=resource_tenant)
    return guard.evaluate_sync(subject, Action("read"), resource, Context(), explain=explain)


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize(
    "subject_attrs,resource_attrs",
    [
        ({}, {}),
        ({"tenant_id": "acme"}, {}),
        ({}, {"tenant_id": "acme"}),
        ({"tenant_id": None}, {"tenant_id": None}),
        ({"tenant_id": None}, {"tenant_id": "acme"}),
        ({"tenant_id": "acme"}, {"tenant_id": None}),
    ],
)
def test_tenant_isolation_missing_or_null_never_permits(strict, subject_attrs, resource_attrs):
    guard = Guard(TENANT_RULE, strict_types=strict)
    result = _decision(guard, subject_attrs, resource_attrs)
    assert result.allowed is False
    assert result.reason == "condition_type_mismatch"


@pytest.mark.parametrize("strict", [False, True])
def test_matching_real_tenants_permit_and_different_tenants_deny(strict):
    guard = Guard(TENANT_RULE, strict_types=strict)
    assert _decision(guard, {"tenant_id": "a"}, {"tenant_id": "a"}).allowed
    assert not _decision(guard, {"tenant_id": "a"}, {"tenant_id": "b"}).allowed


@pytest.mark.parametrize("operator", ["==", "!="])
@pytest.mark.parametrize("strict", [False, True])
def test_missing_or_null_operands_raise_instead_of_granting(operator, strict):
    env = {"a": {}, "b": None, "__strict_types__": strict}
    for first in ({"attr": "a.missing"}, {"attr": "b"}, None):
        with pytest.raises(ConditionTypeError):
            eval_condition({operator: [first, {"attr": "b"}]}, env)
        with pytest.raises(ConditionTypeError):
            eval_condition({"not": {operator: [first, 1]}}, env)


def test_resolve_keeps_backward_compatible_none_default_and_can_detect_missing():
    env = {"root": {"null": None, "node": {"v": 1}}, "obj": SimpleNamespace(x=3)}
    missing = object()
    assert resolve({"attr": "root.node.v"}, env, missing=missing) == 1
    assert resolve({"attr": "root.null"}, env, missing=missing) is None
    assert resolve({"attr": "root.nope"}, env) is None
    assert resolve({"attr": "root.nope"}, env, missing=missing) is missing
    assert resolve({"attr": "root.node.nope"}, env, missing=missing) is missing
    assert resolve({"attr": "obj.x"}, env, missing=missing) == 3
    assert resolve({"attr": "obj.nope"}, env, missing=missing) is missing
    assert resolve({"attr": "root.null.child"}, env, missing=missing) is missing
    assert resolve(7, env, missing=missing) == 7


@pytest.mark.parametrize("left,right", [(True, 1), (False, 0), (1, 1.0), (1.0, 1)])
def test_strict_equality_rejects_mixed_types_instead_of_python_equal(left, right):
    for operator in ("==", "!="):
        with pytest.raises(ConditionTypeError):
            eval_condition({operator: [left, right]}, {"__strict_types__": True})
    assert eval_condition({"==": [left, right]}, {}) is True
    assert eval_condition({"!=": [left, right]}, {}) is False


def test_strict_equality_allows_real_equal_types():
    for left, right in ((True, True), (0, 0), (1.0, 1.0), ("u", "u")):
        env = {"__strict_types__": True}
        assert eval_condition({"==": [left, right]}, env) is True
        assert eval_condition({"!=": [left, right]}, env) is False
    assert eval_condition({"==": [1, 2]}, {"__strict_types__": True}) is False
    assert eval_condition({"!=": [1, 2]}, {"__strict_types__": True}) is True


@pytest.mark.parametrize(
    "rule,resource",
    [
        ({"id": 1}, {"id": True}),
        ({"id": 1.0}, {"id": 1}),
        ({"attrs": {"flag": 1}}, {"attrs": {"flag": True}}),
        ({"attrs": {"flag": [1, 2]}}, {"attrs": {"flag": True}}),
        ({"attrs": {"flag": [1, 2.0]}}, {"attrs": {"flag": 2}}),
    ],
)
def test_strict_resource_matching_does_not_conflate_types(rule, resource):
    assert match_resource(rule, resource, strict=True) is False


def test_strict_resource_matching_still_accepts_exact_values():
    assert match_resource(
        {"id": 1, "attrs": {"flag": [True]}},
        {"id": 1, "attrs": {"flag": True}},
        strict=True,
    )
    assert match_resource({"attrs": {"flag": False}}, {"attrs": {"flag": False}}, strict=True)


def test_strict_guard_denies_mixed_tenant_types_even_if_equal_in_python():
    guard = Guard(TENANT_RULE, strict_types=True)
    result = _decision(guard, {"tenant_id": True}, {"tenant_id": 1}, explain=True)
    assert not result.allowed
    assert result.reason == "condition_type_mismatch"
    assert result.trace is not None
    assert result.trace[0].skip_reason == "condition_type_mismatch"


def test_lax_guard_preserves_existing_numeric_bool_equality():
    guard = Guard(TENANT_RULE, strict_types=False)
    assert _decision(guard, {"tenant_id": True}, {"tenant_id": 1}).allowed


@pytest.mark.parametrize("operator", ["==", "!="])
@pytest.mark.parametrize("negated", [False, True])
def test_guard_never_permits_missing_comparison_even_when_negated(operator, negated):
    condition = {operator: [{"attr": "subject.attrs.tenant_id"}, "acme"]}
    if negated:
        condition = {"not": condition}
    policy = {
        "rules": [
            {
                "id": "missing",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "condition": condition,
            }
        ]
    }
    decision = _decision(Guard(policy), {}, {})
    assert not decision.allowed
    assert decision.reason == "condition_type_mismatch"


@pytest.mark.asyncio
async def test_async_guard_fails_closed_for_absent_tenant_in_strict_mode():
    guard = Guard(TENANT_RULE, strict_types=True)
    decision = await guard.evaluate_async(
        Subject("u", attrs={}),
        Action("read"),
        Resource("doc", "d", attrs={}),
        Context(),
        explain=True,
    )
    assert not decision.allowed
    assert decision.reason == "condition_type_mismatch"
    assert decision.trace is not None
    assert decision.trace[0].skip_reason == "condition_type_mismatch"
