"""S09 regression: HTTP source ETags are cached, so a poll must issue a GET."""

import sys
from types import SimpleNamespace

import pytest

from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject
from rbacx.policy.loader import HotReloader
from rbacx.store.http_store import HTTPPolicySource

PERMIT = {
    "rules": [{"id": "allow", "effect": "permit", "actions": ["read"], "resource": {"type": "doc"}}]
}
DENY = {
    "rules": [{"id": "revoke", "effect": "deny", "actions": ["read"], "resource": {"type": "doc"}}]
}


def _decision(guard):
    return guard.evaluate_sync(Subject("user"), Action("read"), Resource("doc"), Context()).effect


class FakeHTTP:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []

    def get(self, url, *, headers, **options):
        self.calls.append((url, dict(headers), options))
        status, etag, policy = next(self.replies)

        class Response:
            status_code = status
            headers = {"ETag": etag} if etag else {}

            def raise_for_status(self):
                assert self.status_code in (200, 304)

            def json(self):
                return policy

        return Response()


def test_http_poll_gets_again_after_200_and_304(monkeypatch):
    server = FakeHTTP(
        [(200, '"v1"', PERMIT), (304, None, None), (200, '"v2"', DENY), (304, None, None)]
    )
    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(get=server.get))
    guard = Guard(DENY)
    source = HTTPPolicySource("https://policies.example.com/access", block_private_ips=False)
    reloader = HotReloader(guard, source, initial_load=True)

    assert reloader.check_and_reload() is True
    assert _decision(guard) == "permit"
    assert reloader.last_etag == '"v1"'
    assert reloader.check_and_reload() is False
    assert _decision(guard) == "permit"
    assert reloader.check_and_reload() is True
    assert _decision(guard) == "deny"
    assert reloader.last_etag == '"v2"'
    assert reloader.check_and_reload() is False
    assert [call[1].get("If-None-Match") for call in server.calls] == [None, '"v1"', '"v1"', '"v2"']


@pytest.mark.asyncio
async def test_http_poll_async_and_legacy_priming(monkeypatch):
    server = FakeHTTP([(200, '"v1"', PERMIT), (304, None, None), (200, '"v2"', DENY)])
    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(get=server.get))
    source = HTTPPolicySource("https://policies.example.com/access", block_private_ips=False)
    assert source.load() == PERMIT
    guard = Guard(PERMIT)
    reloader = HotReloader(guard, source)  # prime cached v1 at construction
    assert await reloader.check_and_reload_async() is False
    assert _decision(guard) == "permit"
    assert await reloader.check_and_reload_async() is True
    assert _decision(guard) == "deny"
    assert len(server.calls) == 3


def test_http_without_etag_reloads_each_time(monkeypatch):
    server = FakeHTTP([(200, None, PERMIT), (200, None, DENY)])
    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(get=server.get))
    guard = Guard(DENY)
    reloader = HotReloader(
        guard, HTTPPolicySource("https://policies.example.com/access", block_private_ips=False)
    )
    assert reloader.check_and_reload() is True
    assert _decision(guard) == "permit"
    assert reloader.check_and_reload() is True
    assert _decision(guard) == "deny"
    assert len(server.calls) == 2
