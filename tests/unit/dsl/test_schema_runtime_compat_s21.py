"""S21: schema must agree with policy forms accepted by the runtime."""

import pytest
from jsonschema import Draft202012Validator, ValidationError

from rbacx.core.policyset import decide
from rbacx.dsl.validate import validate_policy


def _rule(**overrides):
    rule = {"id": "read-doc", "effect": "permit", "actions": ["read"]}
    rule.update(overrides)
    return rule


@pytest.mark.parametrize(
    "rule",
    [
        _rule(),
        _rule(resource={}),
        _rule(resource={"type": "doc"}),
        _rule(resource={"id": "d1"}),
        _rule(resource={"attrs": {"tenant_id": "t1"}}),
        _rule(resource={"attributes": {"tenant_id": "t1"}}),
        _rule(resource={"type": "doc", "id": "d1", "attrs": {}}),
    ],
    ids=[
        "omitted-resource",
        "empty-resource",
        "type-only",
        "id-only",
        "attrs",
        "attributes-alias",
        "empty-attrs",
    ],
)
def test_resource_selectors_supported_by_runtime_pass_schema(rule):
    validate_policy({"rules": [rule]})


def test_policy_ids_supported_in_children_and_nested_policy_sets():
    policy = {
        "algorithm": "deny-overrides",
        "policies": [
            {
                "id": "division",
                "algorithm": "first-applicable",
                "policies": [{"id": "team", "rules": [_rule(resource={"type": "doc"})]}],
            }
        ],
    }
    validate_policy(policy)
    result = decide(policy, {"action": "read", "resource": {"type": "doc"}})
    assert result["decision"] == "permit"
    assert result["policy_id"] == "division"


def test_named_simple_child_policy_passes_schema():
    validate_policy({"policies": [{"id": "team", "rules": [_rule()]}]})


@pytest.mark.parametrize(
    "rule",
    [
        _rule(effect=None),
        _rule(effect="permti"),
        {"id": "r", "actions": ["read"]},
        _rule(resource=None),
        _rule(resource={"attrs": None}),
        _rule(resource={"attributes": "not-a-mapping"}),
        _rule(resource={"attrs": {}, "attributes": {}}),
        _rule(actions=[]),
    ],
    ids=[
        "null-effect",
        "unknown-effect",
        "missing-effect",
        "null-resource",
        "null-attrs",
        "bad-alias",
        "ambiguous-alias",
        "empty-actions",
    ],
)
def test_schema_still_rejects_malformed_rules(rule):
    with pytest.raises(ValidationError):
        validate_policy({"rules": [rule]})


def test_nested_policy_set_must_have_exactly_one_child_kind():
    for child in ({"id": "invalid"}, {"rules": [], "policies": []}):
        with pytest.raises(ValidationError):
            validate_policy({"policies": [child]})


def test_policy_schema_itself_is_valid():
    import json
    from importlib import resources

    schema = json.loads(
        resources.files("rbacx.dsl").joinpath("policy.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)


def test_cli_accepts_named_nested_policy_set(tmp_path, capsys):
    import json
    from types import SimpleNamespace

    from rbacx import cli

    doc = {"policies": [{"id": "outer", "policies": [{"id": "inner", "rules": [_rule()]}]}]}
    path = tmp_path / "policyset.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    result = cli.cmd_validate(SimpleNamespace(policy=str(path), policyset=True, format="json"))
    assert result == cli.EXIT_OK
    assert capsys.readouterr().out.strip() == "[]"


def test_cli_accepts_rule_without_explicit_resource(tmp_path, capsys):
    import json
    from types import SimpleNamespace

    from rbacx import cli

    path = tmp_path / "unscoped.json"
    path.write_text(json.dumps({"rules": [_rule()]}), encoding="utf-8")
    result = cli.cmd_validate(SimpleNamespace(policy=str(path), policyset=False, format="json"))
    assert result == cli.EXIT_OK
    assert capsys.readouterr().out.strip() == "[]"
