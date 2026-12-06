"""RBACX 2.0 strict-by-default behavior and explicit 1.x opt-out."""

from datetime import datetime, timezone

import pytest

from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject
from rbacx.core.policy import ConditionTypeError, eval_condition

TENANT_POLICY = {
    "rules": [
        {
            "id": "tenant",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "doc"},
            "condition": {
                "==": [
                    {"attr": "subject.attrs.tenant"},
                    {"attr": "resource.attrs.tenant"},
                ]
            },
        }
    ]
}


def _decision(guard, subject_tenant, resource_tenant):
    return guard.evaluate_sync(
        Subject(id="u", attrs={"tenant": subject_tenant}),
        Action("read"),
        Resource(type="doc", id="d1", attrs={"tenant": resource_tenant}),
        Context(),
    )


def test_guard_is_strict_without_argument():
    guard = Guard(TENANT_POLICY)
    assert guard.strict_types is True
    decision = _decision(guard, True, 1)
    assert decision.allowed is False
    assert decision.reason == "condition_type_mismatch"


def test_lax_compatibility_requires_explicit_opt_out():
    guard = Guard(TENANT_POLICY, strict_types=False)
    assert guard.strict_types is False
    assert _decision(guard, True, 1).allowed is True


@pytest.mark.parametrize("left,right", [(1, 1.0), (False, 0), (True, 1)])
def test_default_strict_refuses_python_numeric_aliases(left, right):
    assert not _decision(Guard(TENANT_POLICY), left, right).allowed
    assert _decision(Guard(TENANT_POLICY, strict_types=False), left, right).allowed


def test_default_strict_accepts_matching_types():
    assert _decision(Guard(TENANT_POLICY), "acme", "acme").allowed
    assert _decision(Guard(TENANT_POLICY), 1, 1).allowed


def test_default_strict_rejects_resource_attribute_string_coercion():
    policy = {
        "rules": [
            {
                "id": "v",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc", "attrs": {"level": "1"}},
            }
        ]
    }
    subject, action = Subject("u"), Action("read")
    resource = Resource("doc", "1", {"level": 1})
    assert not Guard(policy).evaluate_sync(subject, action, resource).allowed
    assert Guard(policy, strict_types=False).evaluate_sync(subject, action, resource).allowed


def test_default_strict_rejects_iso_timestamp_strings():
    policy = {
        "rules": [
            {
                "id": "before",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "condition": {"before": [{"attr": "context.now"}, "2999-01-01T00:00:00Z"]},
            }
        ]
    }
    req = (Subject("u"), Action("read"), Resource("doc"))
    ctx = Context({"now": "2025-01-01T00:00:00Z"})
    denied = Guard(policy).evaluate_sync(*req, ctx)
    assert not denied.allowed
    assert denied.reason == "condition_type_mismatch"
    assert Guard(policy, strict_types=False).evaluate_sync(*req, ctx).allowed


@pytest.mark.parametrize("operator", ["before", "after", "between"])
def test_json_time_literal_works_in_strict_default_with_aware_context(operator):
    """A JSON policy must remain usable with strict typing enabled."""
    now = datetime(2025, 6, 1, tzinfo=timezone.utc)
    if operator == "before":
        expression = {"before": [{"attr": "context.now"}, "2025-12-01T00:00:00Z"]}
    elif operator == "after":
        expression = {"after": [{"attr": "context.now"}, "2025-01-01T00:00:00+00:00"]}
    else:
        expression = {
            "between": [
                {"attr": "context.now"},
                ["2025-01-01T00:00:00Z", "2025-12-01T00:00:00+00:00"],
            ]
        }
    policy = {
        "rules": [
            {
                "id": operator,
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "doc"},
                "condition": expression,
            }
        ]
    }
    guard = Guard(policy)
    assert guard.policy_etag is not None
    assert guard.evaluate_sync(
        Subject("u"), Action("read"), Resource("doc"), Context({"now": now})
    ).allowed


@pytest.mark.parametrize("value", ["garbage", "2025-06-02T00:00:00"])
def test_strict_literal_requires_valid_timezone_qualified_datetime(value):
    with pytest.raises(ConditionTypeError):
        eval_condition(
            {"before": [{"attr": "now"}, value]},
            {"now": datetime(2025, 6, 1, tzinfo=timezone.utc), "__strict_types__": True},
        )


def test_strict_dynamic_range_does_not_coerce_request_supplied_strings():
    with pytest.raises(ConditionTypeError):
        eval_condition(
            {"between": [{"attr": "now"}, {"attr": "range"}]},
            {
                "now": datetime(2025, 6, 1, tzinfo=timezone.utc),
                "range": ["2025-01-01T00:00:00Z", "2025-12-01T00:00:00Z"],
                "__strict_types__": True,
            },
        )


def test_strict_time_rejects_naive_runtime_datetime():
    with pytest.raises(ConditionTypeError):
        eval_condition(
            {"before": [{"attr": "now"}, "2025-12-01T00:00:00Z"]},
            {"now": datetime(2025, 6, 1), "__strict_types__": True},
        )


def test_lax_dynamic_time_range_compatibility_remains_unchanged():
    assert eval_condition(
        {"between": [{"attr": "now"}, {"attr": "range"}]},
        {
            "now": "2025-06-01T00:00:00Z",
            "range": ["2025-01-01T00:00:00Z", "2025-12-01T00:00:00Z"],
        },
    )
