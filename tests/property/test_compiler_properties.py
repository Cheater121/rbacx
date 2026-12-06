"""Differential testing: compiled and interpreted authorization must agree."""

from hypothesis import given, settings
from hypothesis import strategies as st

from rbacx.core.compiler import compile as compile_policy
from rbacx.core.policy import evaluate


@st.composite
def policy_cases(draw):
    rule_specs = draw(
        st.lists(
            st.tuples(
                st.sampled_from(["permit", "deny"]),
                st.sampled_from(["read", "write", "*"]),
                st.sampled_from(
                    [
                        {},
                        {"type": "doc"},
                        {"type": "file"},
                        {"type": "*"},
                        {"type": "doc", "id": "d1"},
                        {"type": "doc", "id": "d2"},
                        {"type": "doc", "attrs": {"visibility": "public"}},
                    ]
                ),
                st.sampled_from(
                    [
                        None,
                        {
                            "==": [
                                {"attr": "subject.attrs.tenant"},
                                {"attr": "resource.attrs.tenant"},
                            ]
                        },
                        {"hasAny": [{"attr": "subject.roles"}, ["admin"]]},
                        {"not": {"==": ["public", "private"]}},
                    ]
                ),
            ),
            max_size=7,
        )
    )
    policy = {
        "algorithm": draw(
            st.sampled_from(
                [
                    "deny-overrides",
                    "permit-overrides",
                    "first-applicable",
                ]
            )
        ),
        "rules": [],
    }
    for index, (effect, action, selector, condition) in enumerate(rule_specs):
        rule = {
            "id": f"r{index}",
            "effect": effect,
            "actions": [action],
            "resource": selector,
        }
        if condition is not None:
            rule["condition"] = condition
        policy["rules"].append(rule)

    env = {
        "action": draw(st.sampled_from(["read", "write"])),
        "subject": {
            "id": "alice",
            "roles": draw(st.sampled_from([[], ["admin"]])),
            "attrs": draw(st.sampled_from([{}, {"tenant": "one"}, {"tenant": "two"}])),
        },
        "resource": {
            "type": draw(st.sampled_from(["doc", "file"])),
            "id": draw(st.sampled_from(["d1", "d2"])),
            "attrs": draw(
                st.sampled_from(
                    [
                        {},
                        {"tenant": "one"},
                        {"tenant": "two"},
                        {"visibility": "public"},
                    ]
                )
            ),
        },
        "context": {},
        "__strict_types__": draw(st.booleans()),
    }
    return policy, env


@given(case=policy_cases())
@settings(max_examples=150, deadline=None)
def test_compiled_decision_matches_interpreter_across_rule_order_and_specificity(case):
    policy, env = case
    interpreted = evaluate(policy, env)
    compiled = compile_policy(policy)(env)
    assert compiled["decision"] == interpreted["decision"]
    # The compiler can reorder equally effective rules between specificity
    # buckets, so rule_id/trace ordering are NOT part of this invariant.
    assert compiled["decision"] in ("permit", "deny")
