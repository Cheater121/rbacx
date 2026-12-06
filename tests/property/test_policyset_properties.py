"""Independent reference models for PolicySet combining algorithms."""

from hypothesis import given, settings
from hypothesis import strategies as st

from rbacx.core.compiler import compile as compile_policy
from rbacx.core.policy import evaluate
from rbacx.core.policyset import decide

ENV = {
    "action": "read",
    "subject": {"id": "alice", "roles": [], "attrs": {}},
    "resource": {"type": "doc", "id": "d1", "attrs": {}},
    "context": {},
}


def _child(index, effect, matches):
    return {
        "id": f"p{index}",
        "rules": [
            {
                "id": f"r{index}",
                "effect": effect,
                "actions": ["read" if matches else "write"],
                "resource": {"type": "doc"},
            }
        ],
    }


@given(
    specifications=st.lists(
        st.tuples(st.sampled_from(["permit", "deny"]), st.booleans()),
        max_size=9,
    ),
    algorithm=st.sampled_from(["deny-overrides", "permit-overrides", "first-applicable"]),
)
@settings(max_examples=150, deadline=None)
def test_policyset_decision_matches_independent_reference(specifications, algorithm):
    policies = [_child(i, effect, matches) for i, (effect, matches) in enumerate(specifications)]
    active = [effect for effect, matches in specifications if matches]
    if algorithm == "deny-overrides":
        expected = "deny" if not active or "deny" in active else "permit"
    elif algorithm == "permit-overrides":
        expected = "permit" if "permit" in active else "deny"
    else:
        expected = active[0] if active else "deny"
    policyset = {"algorithm": algorithm, "policies": policies}
    assert decide(policyset, ENV)["decision"] == expected
    assert compile_policy(policyset)(ENV)["decision"] == expected


@given(
    specifications=st.lists(
        st.tuples(st.sampled_from(["permit", "deny"]), st.booleans()),
        min_size=1,
        max_size=9,
    ),
)
@settings(max_examples=80, deadline=None)
def test_overrides_algorithms_ignore_order_for_the_final_decision(specifications):
    policies = [_child(i, effect, matches) for i, (effect, matches) in enumerate(specifications)]
    for algorithm in ("deny-overrides", "permit-overrides"):
        original = decide({"algorithm": algorithm, "policies": policies}, ENV)["decision"]
        reversed_order = decide(
            {"algorithm": algorithm, "policies": list(reversed(policies))},
            ENV,
        )["decision"]
        assert original == reversed_order


@given(invalid=st.sampled_from([None, 0, "allow", "PERMIT!", [], {}]))
@settings(max_examples=30, deadline=None)
def test_invalid_effect_anywhere_fails_closed_even_after_an_earlier_permit(invalid):
    policy = {
        "algorithm": "first-applicable",
        "rules": [
            {"id": "p", "effect": "permit", "actions": ["read"], "resource": {}},
            {"id": "invalid", "effect": invalid, "actions": ["write"], "resource": {}},
        ],
    }
    for result in (evaluate(policy, ENV), compile_policy(policy)(ENV)):
        assert result["decision"] == "deny"
        assert result["reason"] == "invalid_effect"


@given(algorithm=st.sampled_from(["deny-overrides", "permit-overrides", "first-applicable"]))
@settings(max_examples=20, deadline=None)
def test_nested_invalid_algorithm_cannot_hide_behind_early_permit(algorithm):
    policyset = {
        "algorithm": algorithm,
        "policies": [
            _child(0, "permit", True),
            {
                "id": "nested",
                "algorithm": "not-an-algorithm",
                "policies": [
                    _child(1, "deny", True),
                ],
            },
        ],
    }
    result = decide(policyset, ENV)
    assert result["decision"] == "deny"
    assert result["reason"] == "invalid_algorithm"
