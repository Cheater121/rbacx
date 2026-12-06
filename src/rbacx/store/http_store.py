import ipaddress
import logging
from typing import Any
from urllib.parse import urlparse

from rbacx.core.ports import PolicySource

from .policy_loader import parse_policy_text

logger = logging.getLogger("rbacx.store.http")


def _is_private_ip(host: str) -> bool:
    """Return True if *host* is a numeric IP address in a private/loopback range.

    Hostnames are not resolved during constructor validation; the protected
    socket connector validates DNS responses and pins the destination at
    connection time, avoiding DNS check/use races.
    """
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False  # not an IP literal — cannot determine without DNS
    return not addr.is_global or addr.is_multicast


class HTTPPolicySource(PolicySource):
    """HTTP policy source using ``requests`` with ETag support.

    Security parameters
    -------------------
    verify_ssl : bool
        Passed as ``verify`` to ``requests.get``.  Defaults to ``True``
        (certificate verification enabled).  Set to ``False`` only in
        development environments where you control the server.

    timeout : float
        Request timeout in seconds.  Defaults to ``5.0``.

    allow_redirects : bool
        Passed as ``allow_redirects`` to ``requests.get``.  Defaults to
        ``True``.  Set to ``False`` to prevent open-redirect abuse.

    allowed_schemes : tuple[str, ...]
        URL schemes that are permitted.  Defaults to ``("http", "https")``.
        To restrict to HTTPS only, pass ``("https",)``.

    block_private_ips : bool
        When enabled, rejects non-global IP literals and resolves hostnames at
        socket-connection time, requiring **all** DNS answers to be public.
        Connections use the validated sockaddr directly, preventing a second
        DNS lookup (DNS rebinding). Redirects may stay on the same origin only.
        Ambient HTTP proxies are ignored. Defaults to ``True`` in RBACX 2.0.0. For a trusted private-network
        source, explicitly pass ``block_private_ips=False`` to opt out.

    Extra: rbacx[http]
    """

    # etag() is a local snapshot, not an HTTP probe. The reloader must call
    # load() on every poll; load() uses If-None-Match to avoid refetching unchanged bodies.
    etag_requires_load = True

    def __init__(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        validate_schema: bool = False,
        verify_ssl: bool = True,
        timeout: float = 5.0,
        allow_redirects: bool = True,
        allowed_schemes: tuple[str, ...] = ("http", "https"),
        block_private_ips: bool = True,
    ) -> None:
        self._validate_url(url, allowed_schemes, block_private_ips)
        self.url = url
        self.validate_schema = validate_schema
        self.headers = dict(headers or {})
        self.block_private_ips = bool(block_private_ips)
        self.allowed_schemes = allowed_schemes
        self.verify_ssl = bool(verify_ssl)
        self.timeout = float(timeout)
        self.allow_redirects = bool(allow_redirects)
        self._etag: str | None = None
        self._policy_cache: dict[str, Any] | None = None

    # ------------------------------------------------------------------
    # URL validation helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_url(
        url: str,
        allowed_schemes: tuple[str, ...],
        block_private_ips: bool,
    ) -> None:
        """Validate *url* against scheme whitelist and optional SSRF guard.

        Raises ``ValueError`` with a descriptive message if the URL is
        rejected.  Called once at construction time so that invalid
        configurations are caught eagerly rather than at load time.
        """
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in {s.lower() for s in allowed_schemes}:
            raise ValueError(
                f"HTTPPolicySource: URL scheme {scheme!r} is not allowed "
                f"(allowed: {allowed_schemes!r}).  "
                f"Pass allowed_schemes=('http', 'https') to permit HTTP."
            )
        if block_private_ips:
            host = parsed.hostname or ""
            if _is_private_ip(host):
                raise ValueError(
                    f"HTTPPolicySource: URL host {host!r} resolves to a "
                    f"private/loopback IP address (SSRF guard).  "
                    f"Pass block_private_ips=False to disable this check."
                )

    # ------------------------------------------------------------------
    # PolicySource interface
    # ------------------------------------------------------------------

    def load(self) -> dict[str, Any]:
        try:
            import requests  # type: ignore[import-untyped]
        except Exception as e:  # pragma: no cover - optional extra
            raise RuntimeError("requests is required (install rbacx[http])") from e

        # Build request headers, preserving user-specified values
        hdrs: dict[str, str] = dict(self.headers)
        if self._etag:
            # Conditional GET to avoid downloading body if unchanged
            hdrs.setdefault("If-None-Match", self._etag)

        if self.block_private_ips:
            from ._ssrf import guarded_get

            r = guarded_get(
                self.url,
                headers=hdrs,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=self.allow_redirects,
                allowed_schemes=self.allowed_schemes,
            )
        else:
            r = requests.get(
                self.url,
                headers=hdrs,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=self.allow_redirects,
            )

        # 304 Not Modified: return previously cached policy without mutation
        if getattr(r, "status_code", None) == 304:
            # No change; keep existing ETag (server didn't send a new one)
            if self._policy_cache is not None:
                return self._policy_cache
            # Defensive: on first load with 304 (shouldn't happen), return empty dict
            return {}

        # Any other non-2xx should raise
        if hasattr(r, "raise_for_status"):
            r.raise_for_status()

        # Read the candidate ETag without mutating the last accepted revision.
        etag_header: str | None = None
        try:
            # requests' Headers are case-insensitive, but stubs may be plain dicts
            etag_header = r.headers.get("ETag") if hasattr(r, "headers") else None
            if etag_header is None and isinstance(getattr(r, "headers", None), dict):
                # try lowercase key for simple stubs
                etag_header = r.headers.get("etag")
        except Exception:
            etag_header = None
        # Do not publish this ETag yet: a parse or validation failure must
        # leave the last successfully loaded policy and its validator intact.

        # JSON fast-path: if a .json() method exists, try it regardless of headers.
        # Many tests/stubs provide only .json() with no .text/.content or Content-Type.
        if hasattr(r, "json"):
            try:
                obj = r.json()
            except Exception:
                # Parsing errors can fall back to text; validation errors must
                # propagate, without affecting the cached policy or ETag.
                logger.debug(
                    "HTTPPolicySource: failed to parse JSON from response; falling back to text parsing",
                    exc_info=True,
                )
            else:
                if isinstance(obj, dict):
                    # Optionally validate the policy before accepting the response.
                    if self.validate_schema:
                        from rbacx.dsl.validate import validate_policy

                        validate_policy(obj)
                    return self._remember_policy(obj, etag_header)

        # Determine content-type for parser hints
        content_type: str | None = None
        try:
            ctype = r.headers.get("Content-Type") if hasattr(r, "headers") else None
            if ctype is None and isinstance(getattr(r, "headers", None), dict):
                ctype = r.headers.get("content-type")
            if isinstance(ctype, str):
                content_type = ctype
        except Exception:
            content_type = None

        # Obtain text body; some stubs provide only .text, others only .content
        body_text: str | None = getattr(r, "text", None)
        if body_text is None:
            content = getattr(r, "content", None)
            if isinstance(content, (bytes, bytearray)):
                try:
                    body_text = content.decode("utf-8")
                except Exception:
                    body_text = ""
            else:
                body_text = ""

        # If Content-Type indicates JSON but body text is empty, try JSON API as a last resort
        if (
            (body_text or "") == ""
            and content_type
            and "json" in content_type.lower()
            and hasattr(r, "json")
        ):
            obj = None
            try:
                obj = r.json()
            except Exception:
                # If .json() fails, fall through to text parsing
                obj = None
            if isinstance(obj, dict):
                # Optionally validate; let validation errors propagate
                if self.validate_schema:
                    from rbacx.dsl.validate import validate_policy

                    validate_policy(obj)
                return self._remember_policy(obj, etag_header)

        policy = parse_policy_text(body_text or "", filename=self.url, content_type=content_type)
        # Run schema validation only when explicitly enabled (text branch)
        if self.validate_schema:
            from rbacx.dsl.validate import validate_policy

            validate_policy(policy)
        return self._remember_policy(policy, etag_header)

    def _remember_policy(self, policy: dict[str, Any], etag_header: str | None) -> dict[str, Any]:
        """Publish only a successfully parsed and (if enabled) validated revision.

        A 200 response without an ETag also clears the previous validator,
        preventing a future conditional request for the wrong document.
        """
        self._policy_cache = policy
        self._etag = etag_header if isinstance(etag_header, str) and etag_header else None
        return policy

    def etag(self) -> str | None:
        return self._etag
