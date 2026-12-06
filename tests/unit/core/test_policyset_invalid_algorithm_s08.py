"""S08: an invalid combining algorithm must never turn a deny into a permit."""

import pytest

from rbacx.core.engine import Guard
from rbacx.core.model import Action, Resource, Subject
from rbacx.core.policyset import decide


def _env(explain=False):
    env = {
        "subject": {"id": "alice", "roles": [], "attrs": {}},
        "action": "read",
        "resource": {"id": "doc1", "type": "doc", "attrs": {}},
        "context": {},
    }
    if explain:
        env["__explain__"] = True
    return env


def _policy(effect="permit", *, algorithm=None):
    out = {
        "rules": [
            {
                "id": f"{effect}-rule",
                "effect": effect,
                "actions": ["read"],
                "resource": {"type": "doc"},
            }
        ]
    }
    if algorithm is not None:
        out["algorithm"] = algorithm
    return out


@pytest.mark.parametrize(
    "bad_algorithm",
    ["permti-overrides", "permit_overrides", "", "  deny-overrides  ", None, 123, True, [], {}],
)
@pytest.mark.parametrize("explain", [False, True])
def test_invalid_top_level_policyset_algorithm_never_permits(bad_algorithm, explain):
    out = decide(
        {
            "algorithm": bad_algorithm,
            "policies": [_policy("deny"), _policy("permit")],
        },
        _env(explain),
    )
    assert out == {
        "decision": "deny",
        "reason": "invalid_algorithm",
        "rule_id": None,
        "last_rule_id": None,
        "policy_id": None,
        "obligations": [],
        "trace": [] if explain else None,
    }


@pytest.mark.parametrize(
    "parent_algorithm", ["deny-overrides", "permit-overrides", "first-applicable"]
)
@pytest.mark.parametrize("invalid_node", ["child-policy", "nested-policyset"])
def test_invalid_nested_algorithm_poison_whole_policyset(parent_algorithm, invalid_node):
    if invalid_node == "child-policy":
        invalid_child = _policy("deny", algorithm="permti-overrides")
    else:
        invalid_child = {
            "algorithm": "permti-overrides",
            "policies": [_policy("deny")],
        }
    out = decide(
        {
            "algorithm": parent_algorithm,
            "policies": [_policy("permit"), invalid_child],
        },
        _env(),
    )
    assert out["decision"] == "deny"
    assert out["reason"] == "invalid_algorithm"
    assert out["obligations"] == []


def test_nested_invalid_algorithm_is_checked_before_any_rule_is_evaluated(monkeypatch):
    import rbacx.core.policyset as module

    def unexpected_evaluation(*_args, **_kwargs):
        pytest.fail("must reject invalid combining algorithm before evaluating rules")

    monkeypatch.setattr(module, "evaluate_policy", unexpected_evaluation)
    out = module.decide(
        {
            "algorithm": "first-applicable",
            "policies": [_policy("permit"), {"policies": [_policy("deny", algorithm="typo")]}],
        },
        _env(),
    )
    assert out["decision"] == "deny"
    assert out["reason"] == "invalid_algorithm"


def test_valid_combining_algorithms_keep_their_semantics():
    children = [_policy("deny"), _policy("permit")]
    assert decide({"policies": children}, _env())["decision"] == "deny"
    assert (
        decide({"algorithm": "DENY-OVERRIDES", "policies": children}, _env())["decision"] == "deny"
    )
    assert (
        decide({"algorithm": "permit-overrides", "policies": children}, _env())["decision"]
        == "permit"
    )
    assert (
        decide({"algorithm": "first-applicable", "policies": children}, _env())["decision"]
        == "deny"
    )


def test_shared_child_reference_is_safe():
    shared = _policy("permit")
    out = decide({"policies": [shared, shared]}, _env())
    assert out["decision"] == "permit"


@pytest.mark.asyncio
async def test_guard_invalid_policyset_sync_async_explain_modes_agree():
    guard = Guard(
        {
            "algorithm": "permit-overrides",
            "policies": [_policy("permit"), {"algorithm": "typo", "policies": [_policy("deny")]}],
        },
        validate_policy=False,
    )
    subject = Subject(id="alice")
    action = Action(name="read")
    resource = Resource(type="doc", id="doc1")
    for result in (
        guard.evaluate_sync(subject, action, resource),
        guard.evaluate_sync(subject, action, resource, explain=True),
        await guard.evaluate_async(subject, action, resource),
        await guard.evaluate_async(subject, action, resource, explain=True),
    ):
        assert result.allowed is False
        assert result.effect == "deny"
        assert result.reason == "invalid_algorithm"
