"""Against a real Redis server, not a monkeypatched client."""

import os
import uuid

import redis

from rbacx.core.redis_cache import RedisCache


def test_redis_round_trip_ttl_delete_and_prefix_isolation():
    client = redis.Redis.from_url(
        os.getenv("RBACX_LIVE_REDIS_URL", "redis://127.0.0.1:6379/15"),
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    assert client.ping()
    prefix = f"rbacx:live:{uuid.uuid4().hex}:"
    cache = RedisCache(client, prefix=prefix)
    neighbour = RedisCache(client, prefix=f"{prefix}other:")
    try:
        assert cache.get("item") is None
        cache.set("item", {"allowed": True, "tenant": "alpha"}, ttl=90)
        assert cache.get("item") == {"allowed": True, "tenant": "alpha"}
        assert 0 < client.ttl(f"{prefix}item") <= 90
        neighbour.set("different", {"allowed": False}, ttl=90)
        cache.clear()
        assert cache.get("item") is None
        assert neighbour.get("different") == {"allowed": False}
        cache.set("item", {"allowed": True}, ttl=90)
        cache.delete("item")
        assert cache.get("item") is None
    finally:
        cache.clear()
        neighbour.clear()
        client.close()
