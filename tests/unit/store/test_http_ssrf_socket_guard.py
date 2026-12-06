"""SSRF regression cases: DNS rebinding, redirects and connection pinning."""

from __future__ import annotations

import socket
import sys
import types
from unittest.mock import Mock

import pytest
import requests

from rbacx.store._ssrf import _origin, _public_socket, guarded_get
from rbacx.store.http_store import HTTPPolicySource, _is_private_ip


@pytest.mark.parametrize(
    "ip",
    ["100.64.0.1", "192.0.2.1", "198.18.0.1", "224.0.0.1", "240.0.0.1", "::", "::ffff:127.0.0.1"],
)
def test_non_global_literals_are_rejected(ip: str) -> None:
    assert _is_private_ip(ip)


@pytest.mark.parametrize("ip", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_global_literals_still_supported(ip: str) -> None:
    assert not _is_private_ip(ip)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/a",
        "http://[::ffff:127.0.0.1]/a",
        "http://[fe80::1%25eth0]/a",
        "http://100.64.0.1/a",
        "ftp://public.example/a",
        "http://public.example@127.0.0.1/a",
        "http://name:pw@public.example/a",
        "http:///missing-host",
        "http://public.example:0/a",
        "http://public.example:99999/a",
        "http://public.example/a#fragment",
        "http://public.example/a\\other",
        "http://public.example/a\nother",
        "http://[2001:4860:4860::8888%25lo]/a",
    ],
)
def test_guard_rejects_bad_urls(url: str) -> None:
    with pytest.raises(ValueError):
        _origin(url, ("http", "https"))


def test_guard_rejects_non_string_url() -> None:
    with pytest.raises(ValueError):
        _origin(None, ("http",))  # type: ignore[arg-type]


def test_guard_rejects_disallowed_scheme() -> None:
    with pytest.raises(ValueError, match="disallowed scheme"):
        _origin("http://example.org/a", ("https",))


def test_guard_normalizes_case_default_port_and_trailing_dot() -> None:
    assert _origin("HTTPS://Example.Org.:443/a", ("https",)) == (
        "https",
        "example.org",
        443,
    )
    assert _origin("https://example.org/b", ("https",)) == (
        "https",
        "example.org",
        443,
    )


def test_dns_private_hostname_never_creates_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, 1, 6, "", ("127.0.0.1", 443))]
    )
    sock = Mock()
    monkeypatch.setattr(socket, "socket", sock)
    with pytest.raises(ValueError, match="non-public IP"):
        _public_socket("hostname.example", 443, 5, None, None)
    sock.assert_not_called()


def test_mixed_dns_answers_rejected_before_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
        ],
    )
    sock = Mock()
    monkeypatch.setattr(socket, "socket", sock)
    with pytest.raises(ValueError, match="non-public IP"):
        _public_socket("rebind.example", 443, 2, None, None)
    sock.assert_not_called()


def test_invalid_dns_address_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, 1, 6, "", ("not-a-number", 443))]
    )
    with pytest.raises(ValueError, match="invalid address"):
        _public_socket("bad.example", 443, 2, None, None)


def test_dns_empty_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(OSError, match="no DNS"):
        _public_socket("empty.example", 80, 2, None, None)


def test_socket_uses_only_validated_dns_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def dns(*args, **kwargs):
        calls.append(1)
        ip = "8.8.8.8" if len(calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

    fake = Mock()
    constructor = Mock(return_value=fake)
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    monkeypatch.setattr(socket, "socket", constructor)
    assert (
        _public_socket(
            "rebind.example", 443, 2, ("0.0.0.0", 0), [(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)]
        )
        is fake
    )
    assert len(calls) == 1
    constructor.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM, 6)
    fake.connect.assert_called_once_with(("8.8.8.8", 443))
    fake.settimeout.assert_called_once_with(2)
    fake.bind.assert_called_once_with(("0.0.0.0", 0))
    fake.setsockopt.assert_called_once_with(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def test_socket_options_accept_bytes_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    """urllib3 socket_options can contain integer *or* binary option values."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        ],
    )
    fake = Mock()
    monkeypatch.setattr(socket, "socket", Mock(return_value=fake))
    option_bytes = b"\x01\x00\x00\x00"
    options: list[tuple[int, int, int | bytes]] = [
        (socket.SOL_SOCKET, socket.SO_REUSEADDR, option_bytes),
    ]
    assert _public_socket("public.example", 443, 1, None, options) is fake
    fake.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_REUSEADDR, option_bytes)
    fake.connect.assert_called_once_with(("8.8.8.8", 443))


def test_socket_connect_retry_and_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        ],
    )
    first = Mock()
    first.connect.side_effect = OSError("connection failed")
    second = Mock()
    socket_factory = Mock(side_effect=[first, second])
    monkeypatch.setattr(socket, "socket", socket_factory)
    assert _public_socket("example.com", 443, None, None, None) is second
    first.close.assert_called_once()
    second.connect.assert_called_once_with(("8.8.8.8", 443))


def test_all_socket_connections_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        ],
    )
    bad_socket = Mock()
    bad_socket.connect.side_effect = OSError("denied")
    monkeypatch.setattr(socket, "socket", lambda *a: bad_socket)
    with pytest.raises(OSError, match="denied"):
        _public_socket("example.com", 443, 1, None, None)
    bad_socket.close.assert_called_once()


def test_dns_failure_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*a, **k):
        raise socket.gaierror("could not resolve")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    with pytest.raises(socket.gaierror):
        _public_socket("unresolvable.example", 443, 1, None, None)


def test_http_policy_source_routes_protected_get(monkeypatch: pytest.MonkeyPatch) -> None:
    import rbacx.store._ssrf as ssrf

    captured: dict = {}

    class Response:
        status_code = 200
        headers = {"ETag": "safe-v2"}

        @staticmethod
        def json():
            return {"rules": []}

        @staticmethod
        def raise_for_status():
            return None

    def fake_guarded_get(url, **kwargs):
        captured.update(kwargs)
        assert url == "https://policies.example.org/policy"
        return Response()

    monkeypatch.setattr(ssrf, "guarded_get", fake_guarded_get)
    source = HTTPPolicySource("https://policies.example.org/policy", block_private_ips=True)
    assert source.load() == {"rules": []}
    assert source.etag() == "safe-v2"
    assert captured["allowed_schemes"] == ("http", "https")
    assert captured["verify"] is True


def test_guarded_requests_ignores_environment_proxies_and_uses_pinning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict = {}
    original_send = requests.adapters.HTTPAdapter.send

    def fake_send(self, request, **kwargs):
        captured["request_url"] = request.url
        captured["adapter"] = self
        captured["kw"] = kwargs
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"rules": []}'
        response.url = request.url
        response.request = request
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", fake_send)
    original_session_get = requests.Session.get

    def get_and_record(self, *args, **kwargs):
        captured["trust_env"] = self.trust_env
        captured["http_cls"] = (
            self.adapters["http://"].poolmanager.pool_classes_by_scheme["http"].ConnectionCls
        )
        captured["https_cls"] = (
            self.adapters["https://"].poolmanager.pool_classes_by_scheme["https"].ConnectionCls
        )
        return original_session_get(self, *args, **kwargs)

    monkeypatch.setattr(requests.Session, "get", get_and_record)
    response = guarded_get(
        "https://policies.example.org/policy",
        headers={"If-None-Match": "v1"},
        timeout=3,
        verify=True,
        allow_redirects=False,
        allowed_schemes=("https",),
    )
    assert response.status_code == 200
    assert captured["trust_env"] is False
    assert captured["http_cls"].__name__ == "PublicHTTPConnection"
    assert captured["https_cls"].__name__ == "PublicHTTPSConnection"
    assert captured["request_url"] == "https://policies.example.org/policy"
    assert captured["kw"] == {
        "stream": False,
        "timeout": 3,
        "verify": True,
        "cert": None,
        "proxies": {},
    }
    # The patched send is the only layer bypassing the actual TCP connection.
    assert original_send is not captured["adapter"].send


def test_same_origin_redirect_allowed_and_cross_origin_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts: list[str] = []

    def fake_send(self, request, **kwargs):
        attempts.append(request.url)
        result = requests.Response()
        result.url = request.url
        result.request = request
        result.status_code = 302 if len(attempts) == 1 else 200
        result.headers["Location"] = "/new" if len(attempts) == 1 else ""
        result._content = b'{"rules": []}'
        return result

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", fake_send)
    guarded_get(
        "https://policies.example.org/old",
        headers={},
        timeout=1,
        verify=True,
        allow_redirects=True,
        allowed_schemes=("https",),
    )
    assert attempts == ["https://policies.example.org/old", "https://policies.example.org/new"]

    attempts.clear()

    def external_redirect(self, request, **kwargs):
        attempts.append(request.url)
        result = requests.Response()
        result.url = request.url
        result.request = request
        result.status_code = 302
        result.headers["Location"] = "https://169.254.169.254/latest/meta-data/"
        result._content = b""
        return result

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", external_redirect)
    with pytest.raises(ValueError, match="non-public IP"):
        guarded_get(
            "https://policies.example.org/old",
            headers={},
            timeout=1,
            verify=True,
            allow_redirects=True,
            allowed_schemes=("https",),
        )
    assert attempts == ["https://policies.example.org/old"]


def test_same_public_ip_cross_origin_redirect_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = []

    def send(self, request, **kwargs):
        attempts.append(request.url)
        result = requests.Response()
        result.url, result.request = request.url, request
        result.status_code = 302
        result.headers["Location"] = "https://other-public.example/safe"
        result._content = b""
        return result

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    with pytest.raises(ValueError, match="changes origin"):
        guarded_get(
            "https://policies.example.org/p",
            headers={},
            timeout=2,
            verify=True,
            allow_redirects=True,
            allowed_schemes=("https",),
        )
    assert len(attempts) == 1


def test_host_header_disallowed() -> None:
    with pytest.raises(ValueError, match="Host"):
        guarded_get(
            "https://policies.example.org/p",
            headers={"host": "metadata.internal"},
            timeout=2,
            verify=True,
            allow_redirects=False,
            allowed_schemes=("https",),
        )


def test_block_private_ips_false_keeps_existing_requests_get(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[str] = []

    class Response:
        status_code = 200
        headers = {}

        def json(self):
            return {"rules": []}

        def raise_for_status(self):
            return None

    def fake_get(url, **kw):
        captured.append(url)
        return Response()

    monkeypatch.setitem(sys.modules, "requests", types.SimpleNamespace(get=fake_get))
    source = HTTPPolicySource("http://localhost/policy", block_private_ips=False)
    assert source.load() == {"rules": []}
    assert captured == ["http://localhost/policy"]


def test_public_ip_literal_reaches_origin() -> None:
    assert _origin("http://8.8.8.8/public", ("http",)) == ("http", "8.8.8.8", 80)


def test_none_timeout_keeps_socket_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        ],
    )
    sock = Mock()
    monkeypatch.setattr(socket, "socket", lambda *a: sock)
    assert _public_socket("public.example", 443, None, None, None) is sock
    sock.settimeout.assert_not_called()


def test_both_pinned_connection_classes_use_socket_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    saved: dict[str, type] = {}
    result = object()
    import rbacx.store._ssrf as ssrf

    def capture(self, *args, **kwargs):
        for scheme in ("http", "https"):
            adapter = self.adapters[scheme + "://"]
            saved[scheme] = adapter.poolmanager.pool_classes_by_scheme[scheme].ConnectionCls
        return result

    monkeypatch.setattr(requests.Session, "get", capture)
    assert (
        guarded_get(
            "https://policies.example.org/a",
            headers={},
            timeout=2,
            verify=True,
            allow_redirects=False,
            allowed_schemes=("https",),
        )
        is result
    )

    conn_socket = object()
    checked = Mock(return_value=conn_socket)
    monkeypatch.setattr(ssrf, "_public_socket", checked)
    for scheme in ("http", "https"):
        conn = saved[scheme](host="policies.example.org", port=443, timeout=3)
        assert conn._new_conn() is conn_socket
        assert checked.call_args.args[0:2] == ("policies.example.org", 443)
    assert checked.call_count == 2


def test_secure_source_etag_cache_not_modified(monkeypatch: pytest.MonkeyPatch) -> None:
    import rbacx.store._ssrf as ssrf

    class Resp:
        def __init__(self, status, etag=None):
            self.status_code = status
            self.headers = {"ETag": etag} if etag else {}

        def json(self):
            return {"rules": []}

        def raise_for_status(self):
            return None

    responses = [Resp(200, "initial"), Resp(304)]
    seen: list[dict] = []

    def get(url, **kwargs):
        seen.append(kwargs["headers"])
        return responses.pop(0)

    monkeypatch.setattr(ssrf, "guarded_get", get)
    source = HTTPPolicySource("https://policies.example.org/p", block_private_ips=True)
    assert source.load() == {"rules": []}
    assert source.load() == {"rules": []}
    assert source.etag() == "initial"
    assert "If-None-Match" not in seen[0]
    assert seen[1]["If-None-Match"] == "initial"


def test_hostname_resolving_localhost_rejected_through_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Real requests/urllib3 adapter path; DNS is deterministic and no socket opens.
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
        ],
    )
    attempted = Mock()
    monkeypatch.setattr(socket, "socket", attempted)
    with pytest.raises(ValueError, match="non-public IP"):
        guarded_get(
            "https://public-name.example/policy",
            headers={},
            timeout=1,
            verify=True,
            allow_redirects=False,
            allowed_schemes=("https",),
        )
    attempted.assert_not_called()
