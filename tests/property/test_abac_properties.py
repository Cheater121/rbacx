"""Generative ABAC security invariants, not just fixed example assertions."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rbacx.core.policy import ConditionTypeError, eval_condition

# Bound arbitrary values to JSON-compatible scalars; no NaN or Infinity.
scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-100, max_value=100),
    st.floats(allow_nan=False, allow_infinity=False, width=32),
    st.text(max_size=12),
)
non_null_scalar = st.one_of(
    st.booleans(),
    st.integers(min_value=-100, max_value=100),
    st.floats(allow_nan=False, allow_infinity=False, width=32),
    st.text(max_size=12),
)


@given(left=non_null_scalar, right=non_null_scalar, strict=st.booleans())
@settings(max_examples=100, deadline=None)
def test_equality_and_inequality_have_complementary_semantics(left, right, strict):
    env = {"left": left, "right": right, "__strict_types__": strict}
    eq = {"==": [{"attr": "left"}, {"attr": "right"}]}
    ne = {"!=": [{"attr": "left"}, {"attr": "right"}]}
    if strict and type(left) is not type(right):
        with pytest.raises(ConditionTypeError):
            eval_condition(eq, env)
        with pytest.raises(ConditionTypeError):
            eval_condition(ne, env)
        with pytest.raises(ConditionTypeError):
            eval_condition({"not": eq}, env)
    else:
        assert eval_condition(eq, env) is (left == right)
        assert eval_condition(ne, env) is (left != right)
        assert eval_condition(ne, env) is (not eval_condition(eq, env))


@given(value=scalar, strict=st.booleans(), operator=st.sampled_from(["==", "!="]))
@settings(max_examples=60, deadline=None)
def test_missing_or_null_attribute_cannot_be_authorized_by_negation(value, strict, operator):
    for tenant in ({}, {"id": None}):
        env = {"subject": {"attrs": tenant}, "resource": {"attrs": {"id": value}}}
        env["__strict_types__"] = strict
        condition = {
            operator: [
                {"attr": "subject.attrs.id"},
                {"attr": "resource.attrs.id"},
            ]
        }
        with pytest.raises(ConditionTypeError):
            eval_condition(condition, env)
        with pytest.raises(ConditionTypeError):
            eval_condition({"not": condition}, env)


@given(a=st.booleans(), b=st.booleans(), c=st.booleans())
@settings(max_examples=40, deadline=None)
def test_nested_boolean_operations_obey_boolean_algebra(a, b, c):
    env = {}
    assert eval_condition({"not": {"not": a}}, env) is a
    assert eval_condition({"and": [a, {"or": [b, c]}]}, env) is (a and (b or c))
    assert eval_condition({"or": [a, {"and": [b, c]}]}, env) is (a or (b and c))
