"""S13: unknown/malformed condition operators cannot grant access, even under NOT."""

import pytest

from rbacx.core.compiler import compile as compile_policy
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Resource, Subject
from rbacx.core.policy import (
    ConditionTypeError,
    condition_operators_valid,
    eval_condition,
    evaluate,
    rule_conditions_valid,
)
from rbacx.core.policyset import decide
from rbacx.dsl.lint import analyze_policy


def _env(explain=False):
    env = {
        "subject": {"id": "alice", "roles": [], "attrs": {}},
        "resource": {"type": "doc", "id": "1", "attrs": {}},
        "action": "read",
        "context": {},
    }
    if explain:
        env["__explain__"] = True
    return env


def _rule(condition=None, *, action="read", id="r1"):
    rule = {"id": id, "effect": "permit", "actions": [action], "resource": {"type": "doc"}}
    if condition is not None:
        rule["condition"] = condition
    return rule


def _deny_invalid(out, *, policyset=False, explain=False):
    assert out["decision"] == "deny"
    assert out["reason"] == "invalid_condition"
    assert out["rule_id"] is None
    assert out["last_rule_id"] is None
    assert out["obligations"] == []
    assert out["trace"] == ([] if explain else None)
    if policyset:
        assert out["policy_id"] is None


@pytest.mark.parametrize(
    "condition",
    [
        {"typo": [1, 2]},
        {"not": {"typo": [1, 2]}},
        {"and": [{"==": [1, 1]}, {"typo": [1, 2]}]},
        {"or": [{"==": [1, 1]}, {"typo": [1, 2]}]},
        {"not": {"or": [{"==": [1, 2]}, {"typo": [1, 2]}]}},
        {},
        {"==": [1, 1], "not": {"==": [1, 2]}},
        {"and": "oops"},
        {"or": {"typo": [1, 2]}},
    ],
)
def test_unknown_or_malformed_condition_is_rejected(condition):
    assert condition_operators_valid(condition) is False
    assert rule_conditions_valid({"rules": [_rule(condition)]}) is False
    for mode in (False, True):
        _deny_invalid(evaluate({"rules": [_rule(condition)]}, _env(explain=mode)), explain=mode)
        compiled = compile_policy({"rules": [_rule(condition)]})
        _deny_invalid(compiled(_env(explain=mode)), explain=mode)


@pytest.mark.parametrize(
    "condition",
    [
        {"typo": []},
        {"not": {"typo": []}},
        {"not": {"or": [{"==": [1, 2]}, {"typo": []}]}},
        {},
        {"==": [1, 1], "typo": []},
        {"or": [{"==": [1, 1]}, {"typo": []}]},
        {"and": [{"==": [1, 2]}, {"typo": []}]},
    ],
)
def test_eval_condition_raises_on_unknown_operators(condition):
    with pytest.raises(ConditionTypeError, match="unknown_condition_operator"):
        eval_condition(condition, _env())


@pytest.mark.parametrize("algo", ["deny-overrides", "permit-overrides", "first-applicable"])
def test_earlier_permit_cannot_hide_unknown_later_rule(algo):
    policy = {
        "algorithm": algo,
        "rules": [
            _rule(),
            _rule({"not": {"typo": [1, 2]}}, action="write", id="bad"),
        ],
    }
    _deny_invalid(evaluate(policy, _env()))
    _deny_invalid(compile_policy(policy)(_env(explain=True)), explain=True)


@pytest.mark.parametrize("algo", ["deny-overrides", "permit-overrides", "first-applicable"])
@pytest.mark.parametrize("nested", [False, True])
def test_earlier_permit_cannot_hide_unknown_nested_policyset_operator(algo, nested):
    bad = {"rules": [_rule({"not": {"typo": []}})]}
    if nested:
        bad = {"policies": [bad]}
    policyset = {"algorithm": algo, "policies": [{"rules": [_rule()]}, bad]}
    _deny_invalid(decide(policyset, _env()), policyset=True)
    _deny_invalid(compile_policy(policyset)(_env(explain=True)), policyset=True, explain=True)


def test_policyset_rejects_before_any_child_is_evaluated(monkeypatch):
    import rbacx.core.policyset as module

    def forbidden(*args, **kwargs):
        pytest.fail("must validate all child condition operators before evaluation")

    monkeypatch.setattr(module, "evaluate_policy", forbidden)
    bad = {"rules": [_rule({"not": {"typo": []}})]}
    _deny_invalid(module.decide({"policies": [{"rules": [_rule()]}, bad]}, _env()), policyset=True)


@pytest.mark.asyncio
async def test_guard_sync_async_explain_equivalent():
    guard = Guard({"rules": [_rule({"not": {"typo": [1, 2]}})]}, validate_policy=False)
    args = (Subject(id="alice"), Action("read"), Resource(type="doc", id="1"))
    for result in (
        guard.evaluate_sync(*args),
        guard.evaluate_sync(*args, explain=True),
        await guard.evaluate_async(*args),
        await guard.evaluate_async(*args, explain=True),
    ):
        assert result.effect == "deny"
        assert result.allowed is False
        assert result.reason == "invalid_condition"
        assert result.obligations == []


def test_valid_supported_operators_unchanged():
    valid = [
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
    ]
    for name in valid:
        assert condition_operators_valid({name: [1, 2]}) is True
    condition = {"and": [{"==": [1, 1]}, {"not": {"==": [1, 2]}}]}
    assert condition_operators_valid(condition) is True
    assert rule_conditions_valid({"rules": [_rule(condition)]}) is True
    assert eval_condition(condition, _env()) is True
    assert evaluate({"rules": [_rule(condition)]}, _env())["decision"] == "permit"
    assert compile_policy({"rules": [_rule(condition)]})(_env())["decision"] == "permit"
    assert condition_operators_valid(True) is True  # backward-compatible literal condition
    assert rule_conditions_valid({"rules": [_rule()]}) is True
    assert rule_conditions_valid({"rules": None}) is True
    assert rule_conditions_valid({"rules": [None]}) is False


def test_repeated_condition_node_is_handled_without_recursion():
    shared = {"==": [1, 1]}
    cond = {"and": [shared, shared]}
    assert condition_operators_valid(cond) is True
    assert eval_condition(cond, _env()) is True


def test_linter_reports_invalid_condition():
    issues = analyze_policy({"rules": [_rule({"not": {"typo": []}})]})
    assert any(issue["code"] == "INVALID_CONDITION" for issue in issues)
