"""S29 regression: cached authorization decisions must not expose request data in keys."""

import hashlib
import hmac
import re

import pytest

from rbacx.core.cache import DefaultInMemoryCache
from rbacx.core.engine import Guard
from rbacx.core.model import Action, Context, Resource, Subject

POLICY = {
    "rules": [
        {
            "id": "allow-read",
            "effect": "permit",
            "actions": ["read"],
            "resource": {"type": "document"},
        }
    ]
}


def _env(*, token="token-private-123", tenant="secret-tenant-a"):
    return {
        "subject": {
            "id": "private-user@example.com",
            "roles": ["reader"],
            "attrs": {"tenant_id": tenant, "api_token": token},
        },
        "action": "read",
        "resource": {
            "id": "private-document-abc",
            "type": "document",
            "attrs": {"owner_email": "owner@example.com"},
        },
        "context": {"ip": "198.51.100.2", "session": "session-secret-123"},
    }


@pytest.mark.parametrize(
    "secret",
    [
        "private-user@example.com",
        "secret-tenant-a",
        "token-private-123",
        "private-document-abc",
        "owner@example.com",
        "session-secret-123",
        "198.51.100.2",
    ],
)
def test_cache_key_does_not_expose_request_values(secret):
    guard = Guard(POLICY, cache=DefaultInMemoryCache())
    key = guard._cache_key(_env())
    assert key is not None
    assert secret not in key
    assert "subject" not in key
    assert "resource" not in key
    assert "context" not in key
    assert "attrs" not in key
    assert len(key) < 200


def test_cache_key_is_keyed_hmac_not_plain_hash():
    guard = Guard(POLICY)
    env = _env()
    key = guard._cache_key(env)
    assert key is not None
    parts = key.split(":")
    assert len(parts) == 4
    namespace, etag, version, digest = parts
    assert namespace == guard._cache_namespace
    assert etag == guard.policy_etag
    assert version == "hmac-sha256"
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    raw = guard._normalize_env_for_cache(env).encode("utf-8")
    assert digest == hmac.new(guard._cache_key_secret, raw, hashlib.sha256).hexdigest()
    assert digest != hashlib.sha256(raw).hexdigest()


def test_cache_key_is_stable_across_ordering_and_calls():
    guard = Guard(POLICY)
    env = _env()
    alt = _env()
    alt["subject"]["attrs"] = dict(reversed(list(alt["subject"]["attrs"].items())))
    assert guard._cache_key(env) == guard._cache_key(alt)
    assert guard._cache_key(env) == guard._cache_key(env)


@pytest.mark.parametrize(
    "change",
    [
        lambda env: env["subject"]["attrs"].update(tenant_id="secret-tenant-b"),
        lambda env: env["subject"]["attrs"].update(api_token="token-private-999"),
        lambda env: env["resource"].update(id="another-document"),
        lambda env: env["context"].update(session="another-session"),
        lambda env: env.update(__strict_types__=True),
        lambda env: env.update(__explain__=True),
    ],
)
def test_cache_key_changes_for_different_request_or_mode(change):
    guard = Guard(POLICY)
    original = _env()
    changed = _env()
    change(changed)
    assert guard._cache_key(original) != guard._cache_key(changed)


def test_guards_with_same_policy_have_distinct_keys_and_secrets():
    first = Guard(POLICY)
    second = Guard(POLICY)
    assert first._cache_key(_env()) != second._cache_key(_env())
    assert first._cache_key_secret != second._cache_key_secret


def test_policy_replacement_changes_key_without_exposing_values():
    guard = Guard(POLICY)
    old = guard._cache_key(_env())
    guard.set_policy({"rules": []})
    key = guard._cache_key(_env())
    assert old != key
    assert key is not None
    assert "private-user" not in key


def test_cache_key_uses_hmac_even_when_serialization_falls_back_to_repr():
    guard = Guard(POLICY)
    env = {}
    env["self"] = env
    env["secret"] = "secret-in-circular-object"
    key = guard._cache_key(env)
    assert key is not None
    assert "secret-in-circular-object" not in key
    assert key == guard._cache_key(env)


def test_real_cache_backend_receives_only_opaque_key():
    class SpyCache(DefaultInMemoryCache):
        def __init__(self):
            super().__init__()
            self.keys = []

        def get(self, key):
            self.keys.append(key)
            return super().get(key)

        def set(self, key, value, ttl=None):
            self.keys.append(key)
            return super().set(key, value, ttl)

    cache = SpyCache()
    guard = Guard(POLICY, cache=cache)
    subject = Subject(
        "private-user@example.com", roles=["reader"], attrs={"api_token": "secret-token"}
    )
    args = (
        subject,
        Action("read"),
        Resource("document", "private-document-abc"),
        Context(attrs={"session": "session-secret-123"}),
    )
    assert guard.evaluate_sync(*args).allowed
    assert guard.evaluate_sync(*args).allowed
    assert len(cache.keys) >= 3
    assert len(set(cache.keys)) == 1
    for key in cache.keys:
        assert "secret" not in key
        assert "private" not in key
        assert len(key) < 200


def test_key_length_is_independent_of_large_sensitive_attributes():
    guard = Guard(POLICY)
    env = _env(token="opaque-" + "x" * 100_000)
    key = guard._cache_key(env)
    assert key is not None
    assert len(key) < 200
    assert "opaque" not in key


def test_redis_adapter_receives_no_plaintext_request_attributes():
    from rbacx.core.redis_cache import RedisCache

    class FakeRedis:
        def __init__(self):
            self.values = {}

        def get(self, key):
            return self.values.get(key)

        def setex(self, key, ttl, value):
            self.values[key] = value

    client = FakeRedis()
    guard = Guard(POLICY, cache=RedisCache(client, prefix="rbacx:", default_ttl=60))
    args = (
        Subject("user.secret@example.com", attrs={"tenant": "small-secret"}),
        Action("read"),
        Resource("document", "doc-secret-99"),
        Context(attrs={"access_token": "secret-jwt-value"}),
    )
    assert guard.evaluate_sync(*args).allowed
    assert guard.evaluate_sync(*args).allowed
    assert len(client.values) == 1
    key = next(iter(client.values))
    assert key.startswith("rbacx:")
    for value in ("user.secret@example.com", "small-secret", "doc-secret-99", "secret-jwt-value"):
        assert value not in key
    assert len(key) < 210
