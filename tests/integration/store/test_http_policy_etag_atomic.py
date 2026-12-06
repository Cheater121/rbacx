"""S10: a rejected HTTP policy must not advance the cached ETag."""

import json
import sys
from types import SimpleNamespace

import pytest

from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject
from rbacx.policy.loader import HotReloader
from rbacx.store.http_store import HTTPPolicySource

GOOD_V1 = {
    "rules": [{"id": "allow", "effect": "permit", "actions": ["read"], "resource": {"type": "doc"}}]
}
GOOD_V2 = {
    "rules": [{"id": "block", "effect": "deny", "actions": ["read"], "resource": {"type": "doc"}}]
}
INVALID = {"rules": "not-an-array"}


class Response:
    def __init__(
        self, *, tag=None, payload=None, status=200, text=None, content_type="application/json"
    ):
        self.status_code = status
        self.headers = {"Content-Type": content_type}
        if tag is not None:
            self.headers["ETag"] = tag
        self.payload = payload
        self.text = json.dumps(payload) if text is None else text

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload

    def raise_for_status(self):
        assert self.status_code in (200, 304)


class Server:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.sent_tags = []

    def get(self, url, *, headers, **options):
        self.sent_tags.append(headers.get("If-None-Match"))
        return next(self.responses)


def make_source(monkeypatch, *replies, validate_schema=True):
    server = Server(*replies)
    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(get=server.get))

    # Some older test modules replace the validator in sys.modules globally.
    # Set a deterministic schema checker here to isolate these regression tests.
    def validate_policy(policy):
        if not isinstance(policy.get("rules"), list):
            raise ValueError("invalid policy schema")

    monkeypatch.setitem(
        sys.modules,
        "rbacx.dsl.validate",
        SimpleNamespace(validate_policy=validate_policy),
    )
    return HTTPPolicySource(
        "https://policy.example/policy.json",
        validate_schema=validate_schema,
        block_private_ips=False,
    ), server


def test_invalid_schema_does_not_commit_new_tag_or_policy(monkeypatch):
    src, server = make_source(
        monkeypatch,
        Response(tag='"v1"', payload=GOOD_V1),
        Response(tag='"v2"', payload=INVALID),
        Response(tag='"v2"', payload=GOOD_V2),
        Response(status=304),
    )
    assert src.load() == GOOD_V1
    assert src.etag() == '"v1"'
    with pytest.raises(ValueError, match="invalid policy schema"):
        src.load()
    assert src.etag() == '"v1"'
    assert src._policy_cache == GOOD_V1
    assert src.load() == GOOD_V2
    assert src.etag() == '"v2"'
    assert src.load() == GOOD_V2
    assert server.sent_tags == [None, '"v1"', '"v1"', '"v2"']


def test_invalid_json_with_new_tag_does_not_poison_cache(monkeypatch):
    src, server = make_source(
        monkeypatch,
        Response(tag="ok", payload=GOOD_V1),
        Response(tag="bad", payload=ValueError("json invalid"), text="{not-json"),
        Response(status=304),
    )
    assert src.load() == GOOD_V1
    with pytest.raises(ValueError):
        src.load()
    assert src.etag() == "ok"
    assert src._policy_cache == GOOD_V1
    assert src.load() == GOOD_V1
    assert server.sent_tags == [None, "ok", "ok"]


def test_invalid_text_yaml_with_new_tag_does_not_poison_cache(monkeypatch):
    yaml = pytest.importorskip("yaml")
    src, _ = make_source(
        monkeypatch,
        Response(tag="v1", payload=GOOD_V1),
        Response(
            tag="invalid",
            payload=ValueError("no JSON"),
            text="rules: [",
            content_type="application/yaml",
        ),
    )
    assert src.load() == GOOD_V1
    with pytest.raises(yaml.YAMLError):
        src.load()
    assert src.etag() == "v1"
    assert src._policy_cache == GOOD_V1


@pytest.mark.parametrize("missing_tag", [None, ""])
def test_successful_response_without_tag_clears_previous_validator(monkeypatch, missing_tag):
    src, server = make_source(
        monkeypatch,
        Response(tag='"v1"', payload=GOOD_V1),
        Response(tag=missing_tag, payload=GOOD_V2),
        Response(payload=GOOD_V1),
    )
    assert src.load() == GOOD_V1
    assert src.load() == GOOD_V2
    assert src.etag() is None
    assert src.load() == GOOD_V1
    assert server.sent_tags == [None, '"v1"', None]


def test_reloader_preserves_policy_after_invalid_refresh_then_revokes(monkeypatch):
    src, server = make_source(
        monkeypatch,
        Response(tag='"v1"', payload=GOOD_V1),
        Response(tag='"invalid"', payload=INVALID),
        Response(tag='"v2"', payload=GOOD_V2),
    )
    guard = Guard(GOOD_V2)
    reloader = HotReloader(guard, src, initial_load=True)

    def get_access():
        return guard.evaluate_sync(Subject("u"), Action("read"), Resource("doc"), Context()).effect

    assert reloader.check_and_reload() is True
    assert get_access() == "permit"
    assert reloader.last_etag == '"v1"'
    assert reloader.check_and_reload() is False
    assert get_access() == "deny"
    assert reloader.last_etag == '"v1"'
    assert reloader.last_error is not None
    assert guard.policy_state == "INVALID"
    assert get_access() == "deny"
    # Force ignores the backoff after an invalid revision is replaced upstream.
    assert reloader.check_and_reload(force=True) is True
    assert get_access() == "deny"
    assert reloader.last_etag == '"v2"'
    assert server.sent_tags == [None, '"v1"', '"v1"']


def test_initial_invalid_response_does_not_seed_etag(monkeypatch):
    src, server = make_source(
        monkeypatch,
        Response(tag="bad", payload=INVALID),
        Response(tag="good", payload=GOOD_V1),
    )
    with pytest.raises(ValueError, match="invalid policy schema"):
        src.load()
    assert src.etag() is None
    assert src._policy_cache is None
    assert src.load() == GOOD_V1
    assert src.etag() == "good"
    assert server.sent_tags == [None, None]


def test_fallback_json_validation_failure_does_not_commit(monkeypatch):
    class FallbackResponse(Response):
        def __init__(self):
            super().__init__(tag="invalid", text="", payload=INVALID)
            self.calls = 0

        def json(self):
            self.calls += 1
            if self.calls == 1:
                raise ValueError("first JSON decoder failed")
            return INVALID

    fallback = FallbackResponse()
    src, server = make_source(
        monkeypatch,
        Response(tag="ok", payload=GOOD_V1),
        fallback,
    )
    assert src.load() == GOOD_V1
    with pytest.raises(ValueError, match="invalid policy schema"):
        src.load()
    assert fallback.calls == 2
    assert src.etag() == "ok"
    assert src._policy_cache == GOOD_V1
    assert server.sent_tags == [None, "ok"]
