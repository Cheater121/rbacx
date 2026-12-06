"""Regression tests for bounded redaction paths (S19)."""

import pytest

from rbacx.obligations.enforcer import _set_by_path, apply_obligations


@pytest.mark.parametrize("path", ["items[-1]", "items[-2].token", "items[2000000]"])
def test_invalid_list_indices_never_change_existing_items(path):
    obj = {"items": [{"token": "first"}, {"token": "last"}]}
    _set_by_path(obj, path, "[REDACTED]")
    assert obj == {"items": [{"token": "first"}, {"token": "last"}]}


def test_oversized_index_never_allocates_missing_list():
    obj = {"account": {"token": "secret"}}
    _set_by_path(obj, "huge[2000000].token", "[REDACTED]")
    assert obj == {"account": {"token": "secret"}}


@pytest.mark.parametrize(
    "path", ["items[-1]", "items[2000000]", "items[bad]", "items[0].token.extra"]
)
def test_strict_enforcer_rejects_bad_path_and_never_silently_skips(path):
    obj = {"items": [{"token": "top-secret"}]}
    with pytest.raises(ValueError):
        apply_obligations(
            obj,
            [{"type": "redact_fields", "fields": [path]}],
            strict=True,
        )
    assert obj == {"items": [{"token": "top-secret"}]}


def test_strict_enforcer_accepts_normal_list_index_and_missing_fields():
    obj = {"items": [{"token": "abc"}], "account": {}}
    out = apply_obligations(
        obj,
        [{"type": "redact_fields", "fields": ["items[0].token", "account.secret"]}],
        strict=True,
    )
    assert out == {"items": [{"token": "[REDACTED]"}], "account": {"secret": "[REDACTED]"}}
    assert obj["items"][0]["token"] == "abc"


def test_bound_allows_existing_high_index_without_growing_list():
    obj = {"items": [{} for _ in range(1200)]}
    _set_by_path(obj, "items[1199].token", "masked")
    assert len(obj["items"]) == 1200
    assert obj["items"][1199] == {"token": "masked"}


@pytest.mark.parametrize("bad", ["", "user..token", 42])
def test_strict_enforcer_rejects_empty_or_nonstr_field_path(bad):
    with pytest.raises(ValueError, match="Invalid redaction field path"):
        _set_by_path({"user": {"token": "sensitive"}}, bad, "masked", strict=True)


@pytest.mark.parametrize("bad", ["[0]", "items[0", "items]", "x[0]tail"])
def test_strict_enforcer_rejects_malformed_list_segment(bad):
    with pytest.raises(ValueError, match="Invalid redaction field path"):
        _set_by_path({}, bad, "masked", strict=True)


def test_strict_list_path_rejects_non_dict_container():
    with pytest.raises(ValueError, match="Invalid redaction path container"):
        _set_by_path([], "items[0]", "masked", strict=True)


def test_strict_list_path_rejects_non_dict_element():
    obj = {"items": ["sensitive"]}
    with pytest.raises(ValueError, match="Invalid redaction path container"):
        _set_by_path(obj, "items[0].token", "masked", strict=True)
    assert obj == {"items": ["sensitive"]}


def test_strict_simple_path_rejects_non_dict_container():
    with pytest.raises(ValueError, match="Invalid redaction path container"):
        _set_by_path([], "token", "masked", strict=True)


def test_legacy_nested_scalar_is_replaced_with_dict():
    obj = {"user": "legacy"}
    _set_by_path(obj, "user.token", "masked")
    assert obj == {"user": {"token": "masked"}}


def test_strict_rejects_nonstrict_obligation_shape():
    with pytest.raises(ValueError, match="Invalid redaction specification"):
        apply_obligations({"x": "secret"}, ["bad"], strict=True)


def test_oversized_growth_is_bounded_even_for_existing_list():
    obj = {"items": [{}]}
    _set_by_path(obj, "items[2000000].secret", "masked")
    assert obj == {"items": [{}]}
