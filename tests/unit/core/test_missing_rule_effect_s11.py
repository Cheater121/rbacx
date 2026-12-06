"""S11: a missing/invalid rule effect must never grant authorization."""

import pytest

from rbacx.core.compiler import compile as compile_policy
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Resource, Subject
from rbacx.core.policy import evaluate
from rbacx.core.policyset import decide
from rbacx.dsl.lint import analyze_policy


def _env(explain=False):
    env = {
        "subject": {"id": "alice", "roles": [], "attrs": {}},
        "action": "read",
        "resource": {"type": "doc", "id": "1", "attrs": {}},
        "context": {},
    }
    if explain:
        env["__explain__"] = True
    return env


def _permit():
    return {
        "id": "permitted",
        "effect": "permit",
        "actions": ["read"],
        "resource": {"type": "doc"},
    }


def _bad_rule(effect):
    rule = {"id": "bad", "actions": ["read"], "resource": {"type": "doc"}}
    if effect != "__missing__":
        rule["effect"] = effect
    return rule


def _assert_safe(result, *, explain=False, policyset=False):
    assert result["decision"] == "deny"
    assert result["reason"] == "invalid_effect"
    assert result["rule_id"] is None
    assert result["last_rule_id"] is None
    assert result["obligations"] == []
    assert result["trace"] == ([] if explain else None)
    if policyset:
        assert result["policy_id"] is None


@pytest.mark.parametrize("effect", ["__missing__", None, "", "permt", "allow", True, 1, [], {}])
@pytest.mark.parametrize("algo", ["deny-overrides", "permit-overrides", "first-applicable"])
def test_invalid_effect_single_policy_does_not_permit(effect, algo):
    policy = {"algorithm": algo, "rules": [_bad_rule(effect)]}
    _assert_safe(evaluate(policy, _env()))
    _assert_safe(compile_policy(policy)(_env()))


@pytest.mark.parametrize("algo", ["deny-overrides", "permit-overrides", "first-applicable"])
@pytest.mark.parametrize("position", ["first", "last"])
def test_invalid_rule_poison_entire_policy_in_any_order(algo, position):
    rules = [_bad_rule("__missing__"), _permit()]
    if position == "last":
        rules.reverse()
    policy = {"algorithm": algo, "rules": rules}
    for result in (evaluate(policy, _env()), compile_policy(policy)(_env())):
        _assert_safe(result)


def test_invalid_effect_in_unmatched_action_still_denies_compiled_and_explain():
    rule = _bad_rule("garbage")
    rule["actions"] = ["write"]
    policy = {"rules": [_permit(), rule]}
    _assert_safe(evaluate(policy, _env(explain=True)), explain=True)
    _assert_safe(compile_policy(policy)(_env()))


@pytest.mark.parametrize("explain", [False, True])
@pytest.mark.parametrize("mode", ["direct", "compiled"])
def test_trace_is_empty_on_invalid_effect(explain, mode):
    policy = {"rules": [_bad_rule("__missing__")]}
    if mode == "direct":
        result = evaluate(policy, _env(explain=explain))
    else:
        result = compile_policy(policy)(_env(explain=explain))
    _assert_safe(result, explain=explain)


@pytest.mark.parametrize(
    "parent_algorithm", ["deny-overrides", "permit-overrides", "first-applicable"]
)
@pytest.mark.parametrize("child_kind", ["single", "nested"])
def test_invalid_effect_poison_policyset_even_after_earlier_permit(parent_algorithm, child_kind):
    child = {"rules": [_bad_rule("__missing__")]}
    if child_kind == "nested":
        child = {"policies": [child]}
    policyset = {"algorithm": parent_algorithm, "policies": [{"rules": [_permit()]}, child]}
    _assert_safe(decide(policyset, _env()), policyset=True)
    _assert_safe(compile_policy(policyset)(_env()), policyset=True)


def test_repeated_shared_policyset_node_is_safe():
    bad = {"rules": [_bad_rule(None)]}
    policyset = {"policies": [bad, bad]}
    _assert_safe(decide(policyset, _env()), policyset=True)


def test_invalid_rule_rejects_before_any_valid_child_evaluated(monkeypatch):
    import rbacx.core.policyset as module

    def no_evaluation(*_args, **_kwargs):
        pytest.fail("must reject malformed policy before evaluating any child")

    monkeypatch.setattr(module, "evaluate_policy", no_evaluation)
    policyset = {
        "algorithm": "first-applicable",
        "policies": [{"rules": [_permit()]}, {"rules": [_bad_rule(None)]}],
    }
    _assert_safe(module.decide(policyset, _env()), policyset=True)


@pytest.mark.asyncio
async def test_guard_invalid_effect_sync_async_explain_equivalent():
    guard = Guard({"rules": [_bad_rule("__missing__")]}, validate_policy=False)
    subject, action, resource = Subject(id="alice"), Action("read"), Resource(type="doc", id="1")
    for result in (
        guard.evaluate_sync(subject, action, resource),
        guard.evaluate_sync(subject, action, resource, explain=True),
        await guard.evaluate_async(subject, action, resource),
        await guard.evaluate_async(subject, action, resource, explain=True),
    ):
        assert result.effect == "deny"
        assert result.allowed is False
        assert result.reason == "invalid_effect"
        assert result.obligations == []


def test_valid_effects_preserve_case_insensitive_compatibility():
    for effect in ("permit", "PERMIT", "Permit", "deny", "DENY"):
        rule = {**_permit(), "effect": effect}
        policy = {"rules": [rule]}
        expected = effect.lower()
        assert evaluate(policy, _env())["decision"] == expected
        assert compile_policy(policy)(_env())["decision"] == expected


def test_linter_reports_missing_and_invalid_effects_without_assuming_permit():
    policy = {"rules": [_bad_rule("__missing__"), _bad_rule(None), _bad_rule("permt"), _permit()]}
    effects = [issue for issue in analyze_policy(policy) if issue["code"] == "INVALID_EFFECT"]
    assert [issue["index"] for issue in effects] == [0, 1, 2]
    assert analyze_policy({"rules": [_permit()]}) == []


def test_non_mapping_rule_does_not_crash_or_authorize():
    policy = {"rules": ["not-a-rule", _permit()]}
    _assert_safe(evaluate(policy, _env()))
    _assert_safe(compile_policy(policy)(_env()))
    _assert_safe(decide({"policies": [policy]}, _env()), policyset=True)
