"""S12: malformed resource constraints must never become implicit wildcards."""

import pytest

from rbacx.core.compiler import compile as compile_policy
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Resource, Subject
from rbacx.core.policy import evaluate, match_resource
from rbacx.core.policyset import decide
from rbacx.dsl.lint import analyze_policy


def _env(explain=False):
    env = {
        "subject": {"id": "alice", "roles": [], "attrs": {}},
        "action": "read",
        "resource": {"type": "doc", "id": "1", "attrs": {"tenant_id": "acme"}},
        "context": {},
    }
    if explain:
        env["__explain__"] = True
    return env


def _permit(resource=None, *, include_resource=True):
    rule = {"id": "permit", "effect": "permit", "actions": ["read"]}
    if include_resource:
        rule["resource"] = resource if resource is not None else {"type": "doc"}
    return rule


def _assert_invalid(result, *, explain=False, policyset=False):
    assert result["decision"] == "deny"
    assert result["reason"] == "invalid_resource"
    assert result["rule_id"] is None
    assert result["last_rule_id"] is None
    assert result["obligations"] == []
    assert result["trace"] == ([] if explain else None)
    if policyset:
        assert result["policy_id"] is None


@pytest.mark.parametrize("key", ["attrs", "attributes"])
@pytest.mark.parametrize("value", [None, "oops", [], 0, False])
@pytest.mark.parametrize("strict", [False, True])
def test_invalid_rule_attribute_shape_fails_closed(key, value, strict):
    rdef = {"type": "doc", key: value}
    assert match_resource(rdef, _env()["resource"], strict=strict) is False
    policy = {"rules": [_permit(rdef)]}
    env = _env()
    if strict:
        env["__strict_types__"] = True
    _assert_invalid(evaluate(policy, env))
    _assert_invalid(compile_policy(policy)(env))


@pytest.mark.parametrize("rdef", [None, "doc", [], False, 8])
def test_explicit_malformed_resource_is_not_wildcard(rdef):
    policy = {"rules": [{**_permit(), "resource": rdef}]}
    _assert_invalid(evaluate(policy, _env()))
    _assert_invalid(compile_policy(policy)(_env()))


@pytest.mark.parametrize("algo", ["deny-overrides", "permit-overrides", "first-applicable"])
@pytest.mark.parametrize("position", ["before", "after"])
def test_malformed_rule_is_not_hidden_by_earlier_permit(algo, position):
    bad = {**_permit(), "id": "bad", "resource": {"type": "doc", "attrs": "oops"}}
    rules = [bad, _permit()]
    if position == "after":
        rules.reverse()
    policy = {"algorithm": algo, "rules": rules}
    _assert_invalid(evaluate(policy, _env(explain=True)), explain=True)
    _assert_invalid(compile_policy(policy)(_env()))


@pytest.mark.parametrize("algo", ["deny-overrides", "permit-overrides", "first-applicable"])
@pytest.mark.parametrize("nested", [False, True])
def test_invalid_resource_in_later_policyset_child_denies(algo, nested):
    bad = {"rules": [_permit({"type": "doc", "attributes": ["oops"]})]}
    if nested:
        bad = {"policies": [bad]}
    policyset = {"algorithm": algo, "policies": [{"rules": [_permit()]}, bad]}
    _assert_invalid(decide(policyset, _env()), policyset=True)
    _assert_invalid(compile_policy(policyset)(_env(explain=True)), explain=True, policyset=True)


def test_policyset_shared_invalid_node_is_rejected():
    bad = {"rules": [_permit({"attrs": None})]}
    _assert_invalid(decide({"policies": [bad, bad]}, _env()), policyset=True)


def test_policyset_detects_invalid_child_before_evaluation(monkeypatch):
    import rbacx.core.policyset as module

    def no_evaluation(*_args, **_kwargs):
        pytest.fail("must reject malformed resource before evaluating any child")

    monkeypatch.setattr(module, "evaluate_policy", no_evaluation)
    policyset = {
        "algorithm": "first-applicable",
        "policies": [
            {"rules": [_permit()]},
            {"policies": [{"rules": [_permit({"attrs": "invalid"})]}]},
        ],
    }
    _assert_invalid(module.decide(policyset, _env()), policyset=True)


@pytest.mark.asyncio
async def test_guard_invalid_resource_sync_async_explain_equivalent():
    guard = Guard({"rules": [_permit({"type": "doc", "attrs": []})]}, validate_policy=False)
    subject, action, resource = Subject(id="alice"), Action("read"), Resource(type="doc", id="1")
    for result in (
        guard.evaluate_sync(subject, action, resource),
        guard.evaluate_sync(subject, action, resource, explain=True),
        await guard.evaluate_async(subject, action, resource),
        await guard.evaluate_async(subject, action, resource, explain=True),
    ):
        assert result.effect == "deny"
        assert result.allowed is False
        assert result.reason == "invalid_resource"
        assert result.obligations == []


@pytest.mark.parametrize(
    "rdef", [{"attrs": {}, "attributes": {}}, {"attrs": {}, "attributes": {"tenant_id": "acme"}}]
)
def test_both_aliases_rejected_to_prevent_ambiguity(rdef):
    policy = {"rules": [_permit(rdef)]}
    _assert_invalid(evaluate(policy, _env()))
    _assert_invalid(compile_policy(policy)(_env()))


def test_valid_empty_and_omitted_resources_remain_wildcards():
    for rule in (_permit(include_resource=False), _permit({}), _permit({"attrs": {}})):
        policy = {"rules": [rule]}
        assert evaluate(policy, _env())["decision"] == "permit"
        assert compile_policy(policy)(_env())["decision"] == "permit"


def test_valid_alias_and_strict_matching_preserved():
    for key in ("attrs", "attributes"):
        rule = _permit({"type": "doc", key: {"tenant_id": "acme"}})
        policy = {"rules": [rule]}
        assert evaluate(policy, _env())["decision"] == "permit"
        assert compile_policy(policy)(_env())["decision"] == "permit"
        assert match_resource(rule["resource"], {"attrs": {"tenant_id": "bad"}}) is False
        assert match_resource(
            rule["resource"], {"type": "doc", "attrs": {"tenant_id": "acme"}}, strict=True
        )


def test_bad_request_attributes_do_not_bypass_required_attributes():
    rdef = {"attrs": {"tenant_id": "acme"}}
    assert match_resource(rdef, {"attrs": None, "attributes": {"tenant_id": "acme"}}) is False
    assert match_resource(rdef, {"attrs": "oops"}) is False
    assert match_resource(rdef, {"attrs": []}) is False


def test_linter_reports_invalid_resource():
    rules = [
        _permit({"type": "doc", "attrs": []}),
        _permit({"type": "doc", "attributes": "oops"}),
        _permit({"type": "doc", "attrs": {"a": 1}}),
    ]
    issues = [i for i in analyze_policy({"rules": rules}) if i["code"] == "INVALID_RESOURCE"]
    assert [i["index"] for i in issues] == [0, 1]


def test_invalid_non_mapping_rule_is_rejected_by_resource_preflight():
    from rbacx.core.policy import rule_resources_valid

    assert rule_resources_valid({"rules": ["not-a-rule"]}) is False
    assert rule_resources_valid({"rules": "not-a-list"}) is True
    assert rule_resources_valid({"rules": [_permit(include_resource=False)]}) is True


def test_linter_handles_non_mapping_resource_and_does_not_infer_coverage():
    from rbacx.dsl.lint import _rattrs, _resource_covers

    invalid = _permit()
    invalid["resource"] = "broken"
    good = _permit({"type": "doc", "attrs": {"tenant_id": "acme"}})
    issues = analyze_policy({"rules": [invalid, good]})
    assert {issue["code"] for issue in issues} >= {"INVALID_RESOURCE", "BROAD_RESOURCE"}
    assert _rattrs(invalid) == {}
    assert _resource_covers(invalid, good) is False
    assert _resource_covers(good, invalid) is False


def test_policyset_rejects_malformed_resource_even_with_action_mismatch():
    policyset = {
        "algorithm": "permit-overrides",
        "policies": [
            {"rules": [_permit()]},
            {"rules": [{**_permit({"attrs": False}), "actions": ["write"]}]},
        ],
    }
    _assert_invalid(decide(policyset, _env(explain=True)), explain=True, policyset=True)
