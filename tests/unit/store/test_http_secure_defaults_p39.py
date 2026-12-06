"""RBACX 2.0.0: SSRF protection is the default, with an explicit intranet opt-out."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from rbacx.store.http_store import HTTPPolicySource


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/policy",
        "http://169.254.169.254/latest/meta-data",
        "http://10.2.3.4/policy",
        "http://[::1]/policy",
    ],
)
def test_private_ip_literals_denied_by_default(url: str) -> None:
    with pytest.raises(ValueError, match="SSRF"):
        HTTPPolicySource(url)


def test_explicit_intranet_opt_out_preserves_legacy_requests_behavior(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    get = Mock()
    response = SimpleNamespace(
        status_code=200,
        headers={},
        json=lambda: {"rules": []},
        raise_for_status=lambda: None,
    )
    get.return_value = response
    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(get=get))
    source = HTTPPolicySource("http://127.0.0.1/policy", block_private_ips=False)
    assert source.block_private_ips is False
    assert source.load() == {"rules": []}
    get.assert_called_once()


def test_default_http_load_uses_guarded_transport_not_requests_get(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rbacx.store import _ssrf

    get = Mock(side_effect=AssertionError("unsafe requests.get called"))
    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(get=get))
    guarded = Mock(
        return_value=SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: {"rules": []},
            raise_for_status=lambda: None,
        )
    )
    monkeypatch.setattr(_ssrf, "guarded_get", guarded)

    source = HTTPPolicySource(
        "https://policies.example.org/rbac.json",
        allowed_schemes=("https",),
        verify_ssl=True,
        allow_redirects=False,
        timeout=3.0,
    )
    assert source.block_private_ips is True
    assert source.load() == {"rules": []}
    get.assert_not_called()
    guarded.assert_called_once_with(
        "https://policies.example.org/rbac.json",
        headers={},
        timeout=3.0,
        verify=True,
        allow_redirects=False,
        allowed_schemes=("https",),
    )
