"""Wait for the four Docker-backed integration APIs (never skip on failure)."""

from __future__ import annotations

import os
import socket
import sys
import time
from urllib.parse import urlparse
from urllib.request import urlopen


def _ready(name: str, raw: str) -> bool:
    url = urlparse(raw if "://" in raw else f"tcp://{raw}")
    host, port = url.hostname, url.port
    if host is None or port is None:
        raise ValueError(f"Invalid endpoint for {name}: {raw!r}")

    if name in ("openfga", "s3mock"):
        # Probe HTTP handlers, not just a TCP listener during application startup.
        suffix = "/stores" if name == "openfga" else "/favicon.ico"
        with urlopen(raw.rstrip("/") + suffix, timeout=2) as response:
            return response.status == 200

    if name == "redis":
        with socket.create_connection((host, port), timeout=2) as connection:
            connection.sendall(b"*1\r\n$4\r\nPING\r\n")
            return connection.recv(64).startswith(b"+PONG")

    # SpiceDB uses gRPC over HTTP/2: a ready gRPC channel is more meaningful
    # than an open but not-yet-serving TCP port.
    import grpc

    channel = grpc.insecure_channel(f"{host}:{port}")
    try:
        grpc.channel_ready_future(channel).result(timeout=2)
        return True
    finally:
        channel.close()


def main() -> int:
    pending = {
        "redis": os.getenv("RBACX_LIVE_REDIS_URL", "redis://127.0.0.1:6379/15"),
        "openfga": os.getenv("RBACX_LIVE_OPENFGA_URL", "http://127.0.0.1:8080"),
        "spicedb": os.getenv("RBACX_LIVE_SPICEDB_ENDPOINT", "127.0.0.1:50051"),
        "s3mock": os.getenv("RBACX_LIVE_S3_ENDPOINT", "http://127.0.0.1:9090"),
    }
    deadline = time.monotonic() + 120
    while pending and time.monotonic() < deadline:
        for name, raw in tuple(pending.items()):
            try:
                if _ready(name, raw):
                    del pending[name]
                    print(f"{name}: application endpoint ready", flush=True)
            except (OSError, TimeoutError, ValueError):
                pass
            except Exception:
                # During container startup, a gRPC or HTTP handler may not yet exist.
                pass
        if pending:
            time.sleep(2)
    if pending:
        print(f"Integration services not ready: {', '.join(pending)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
