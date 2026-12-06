"""Regression tests: Django async middleware uses supported coroutine markers."""

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest


def test_guard_middleware_is_publicly_recognized_as_async(monkeypatch):
    import rbacx.adapters.django.middleware as module

    monkeypatch.setattr(module, "settings", MagicMock(RBACX_GUARD_FACTORY=None))

    async def get_response(request):
        return "ok"

    middleware = module.AsyncRbacxDjangoMiddleware(get_response)
    assert asyncio.iscoroutinefunction(middleware)
    if hasattr(inspect, "markcoroutinefunction"):
        assert inspect.iscoroutinefunction(middleware)


@pytest.mark.asyncio
async def test_guard_middleware_public_marker_keeps_async_call_working(monkeypatch):
    import rbacx.adapters.django.middleware as module

    monkeypatch.setattr(module, "settings", MagicMock(RBACX_GUARD_FACTORY=None))
    responses = []

    async def get_response(request):
        responses.append(request)
        return "ok"

    middleware = module.AsyncRbacxDjangoMiddleware(get_response)
    request = SimpleNamespace()
    assert await middleware(request) == "ok"
    assert responses == [request]
    assert asyncio.iscoroutinefunction(middleware)


def test_trace_middleware_is_publicly_recognized_as_async():
    from rbacx.adapters.django.trace import AsyncTraceIdMiddleware

    async def get_response(request):
        return {}

    middleware = AsyncTraceIdMiddleware(get_response)
    assert asyncio.iscoroutinefunction(middleware)
    if hasattr(inspect, "markcoroutinefunction"):
        assert inspect.iscoroutinefunction(middleware)


def test_marker_falls_back_to_public_asgiref_api_on_older_python(monkeypatch):
    """Python 3.10/3.11 use the asgiref public compatibility helper."""
    import rbacx.adapters.django._async as compat

    # Simulate the absence of inspect.markcoroutinefunction (Python <= 3.11).
    monkeypatch.delattr(inspect, "markcoroutinefunction", raising=False)
    observed = []

    def public_asgiref_marker(obj):
        observed.append(obj)

    def fake_import(name):
        assert name == "asgiref.sync"
        return SimpleNamespace(markcoroutinefunction=public_asgiref_marker)

    monkeypatch.setattr(compat, "import_module", fake_import)
    target = SimpleNamespace()
    compat.mark_async_callable(target)
    assert observed == [target]


def test_marker_prefers_public_inspect_api_when_available(monkeypatch):
    """Cover Python 3.12+ dispatch even when tests run on Python 3.10/3.11.

    ``inspect.markcoroutinefunction`` is absent before Python 3.12, so
    monkeypatch the public API rather than relying on the host interpreter.
    """
    import rbacx.adapters.django._async as compat

    observed = []

    def public_inspect_marker(obj):
        observed.append(obj)

    def unexpected_fallback(name):
        pytest.fail(f"asgiref fallback must not be used when inspect is available: {name}")

    monkeypatch.setattr(
        compat.inspect, "markcoroutinefunction", public_inspect_marker, raising=False
    )
    monkeypatch.setattr(compat, "import_module", unexpected_fallback)
    target = SimpleNamespace()
    compat.mark_async_callable(target)
    assert observed == [target]


def test_guard_factory_uses_django_public_import_string_when_available(monkeypatch):
    """The Django import path also works without importing Django in the test host."""
    import sys
    from types import ModuleType

    from rbacx.adapters.django.middleware import _load_dotted

    django = ModuleType("django")
    django.__path__ = []
    utils = ModuleType("django.utils")
    utils.__path__ = []
    module_loading = ModuleType("django.utils.module_loading")

    def expected():
        return "guard"

    module_loading.import_string = lambda path: expected if path == "app.factory" else None
    monkeypatch.setitem(sys.modules, "django", django)
    monkeypatch.setitem(sys.modules, "django.utils", utils)
    monkeypatch.setitem(sys.modules, "django.utils.module_loading", module_loading)

    assert _load_dotted("app.factory") is expected
