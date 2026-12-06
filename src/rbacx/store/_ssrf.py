"""Socket-level SSRF protection for opt-in remote HTTP policy loading.

This module intentionally has no top-level dependency on requests/urllib3:
HTTP integration remains an optional extra. A protected connection resolves
once, rejects *all* non-global DNS answers, and connects to exactly one of the
validated numeric socket addresses. TLS SNI and certificate checking continue
to use the original hostname, not the selected IP address.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from requests import PreparedRequest, Response


def _origin(url: str, schemes: tuple[str, ...]) -> tuple[str, str, int]:
    """Validate a URL and identify the origin for redirect enforcement."""
    if not isinstance(url, str) or not url or "\\" in url or any(c.isspace() for c in url):
        raise ValueError("HTTP policy URL contains invalid characters")
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {allowed.lower() for allowed in schemes} or scheme not in {"http", "https"}:
        raise ValueError("HTTP policy URL has a disallowed scheme (SSRF guard)")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("HTTP policy URL must have a host and no user credentials (SSRF guard)")
    if parsed.fragment:
        raise ValueError("HTTP policy URL must not contain a fragment (SSRF guard)")
    # Invalid ports raise ValueError via urlsplit's port accessor.
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    if port < 1:
        raise ValueError("HTTP policy URL has an invalid port (SSRF guard)")
    hostname = parsed.hostname.rstrip(".").lower()
    if not hostname or "%" in hostname:
        raise ValueError("HTTP policy URL has an invalid host (SSRF guard)")
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not addr.is_global or addr.is_multicast:
            raise ValueError("HTTP policy URL points to a non-public IP (SSRF guard)")
    return scheme, hostname, port


def _public_socket(
    hostname: str,
    port: int,
    timeout: Any,
    source_address: tuple[str, int] | None,
    socket_options: list[tuple[int, int, int | bytes]] | None,
) -> socket.socket:
    """Resolve once, reject non-public answers, connect only to a checked sockaddr.

    This is performed at connection time, not as a preflight DNS lookup followed
    by a second, attacker-influenceable DNS lookup. It also checks *every*
    answer, rather than selecting whichever address happens to be safe first.
    """
    addresses = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not addresses:
        raise OSError("HTTP policy hostname has no DNS addresses")
    for _family, _kind, _proto, _canonical, sockaddr in addresses:
        try:
            addr = ipaddress.ip_address(sockaddr[0])
        except ValueError as exc:
            raise ValueError("HTTP policy DNS returned an invalid address (SSRF guard)") from exc
        if not addr.is_global or addr.is_multicast:
            raise ValueError("HTTP policy DNS resolved to a non-public IP (SSRF guard)")

    last_error = OSError("HTTP policy socket connection failed")
    for family, kind, proto, _canonical, sockaddr in addresses:
        sock = socket.socket(family, kind, proto)
        try:
            if timeout is not None:
                sock.settimeout(timeout)
            if socket_options:
                for level, option, value in socket_options:
                    sock.setsockopt(level, option, value)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_error = exc
            sock.close()
    raise last_error


def guarded_get(
    url: str,
    *,
    headers: dict[str, str],
    timeout: float,
    verify: bool,
    allow_redirects: bool,
    allowed_schemes: tuple[str, ...],
) -> Any:
    """Fetch with no ambient proxies and a socket-pinning requests adapter.

    Redirects may change the URL path but cannot escape the configured origin.
    Each new socket undergoes fresh DNS validation before TCP connection.
    """
    import requests  # type: ignore[import-untyped]
    from requests.adapters import HTTPAdapter  # type: ignore[import-untyped]
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

    initial_origin = _origin(url, allowed_schemes)

    class PublicHTTPConnection(HTTPConnection):
        def _new_conn(self) -> socket.socket:
            return _public_socket(
                self._dns_host, self.port, self.timeout, self.source_address, self.socket_options
            )

    class PublicHTTPSConnection(HTTPSConnection):
        def _new_conn(self) -> socket.socket:
            return _public_socket(
                self._dns_host, self.port, self.timeout, self.source_address, self.socket_options
            )

    class PublicHTTPConnectionPool(HTTPConnectionPool):
        ConnectionCls = PublicHTTPConnection

    class PublicHTTPSConnectionPool(HTTPSConnectionPool):
        ConnectionCls = PublicHTTPSConnection

    class GuardedAdapter(HTTPAdapter):
        def init_poolmanager(
            self, connections: int, maxsize: int, block: bool = False, **kw: Any
        ) -> None:
            super().init_poolmanager(connections, maxsize, block=block, **kw)
            # Never mutate urllib3's module-global mapping shared with other sessions.
            self.poolmanager.pool_classes_by_scheme = {
                "http": PublicHTTPConnectionPool,
                "https": PublicHTTPSConnectionPool,
            }

        def send(
            self,
            request: PreparedRequest,
            stream: bool = False,
            timeout: float | tuple[float | None, float | None] | None = None,
            verify: bool | str = True,
            cert: str | tuple[str, str] | None = None,
            proxies: dict[str, str] | None = None,
        ) -> Response:
            # Keep the HTTPAdapter signature exact for typed callers, while
            # validating the *actual* redirected request before every send.
            if _origin(cast(str, request.url), allowed_schemes) != initial_origin:
                raise ValueError("HTTP policy redirect changes origin (SSRF guard)")
            return super().send(
                request,
                stream=stream,
                timeout=timeout,
                verify=verify,
                cert=cert,
                proxies=proxies,
            )

    if any(name.lower() == "host" for name in headers):
        raise ValueError("Custom Host headers are not allowed with the SSRF guard")

    with requests.Session() as session:
        # Avoid implicit HTTP(S)_PROXY / ALL_PROXY and ~/.netrc credentials.
        session.trust_env = False
        session.mount("http://", GuardedAdapter())
        session.mount("https://", GuardedAdapter())
        return session.get(
            url, headers=headers, timeout=timeout, verify=verify, allow_redirects=allow_redirects
        )
