"""S23 regression tests: nonblocking Starlette guards and private denial bodies."""

import asyncio
import json
import threading
from types import SimpleNamespace

import pytest

pytest.importorskip("starlette")

from starlette.responses import JSONResponse

from rbacx.adapters.starlette import require_access


@pytest.fixture(autouse=True)
def _isolate_response_factory(monkeypatch):
    # Other legacy tests replace this module global without restoring it.
    monkeypatch.setitem(require_access.__globals__, "JSONResponse", JSONResponse)


def _build_env(_request):
    return ("alice", "read", "document", None)


@pytest.mark.asyncio
async def test_async_guard_is_preferred_over_sync_guard():
    calls = []

    class Guard:
        async def evaluate_async(self, *args):
            calls.append(("async", args))
            return SimpleNamespace(allowed=True)

        def evaluate_sync(self, *_args):
            raise AssertionError("must not call synchronous guard")

    async def handler(_request):
        calls.append(("handler", None))
        return "ok"

    wrapped = require_access(Guard(), _build_env)(handler)
    assert await wrapped(object()) == "ok"
    assert calls == [("async", ("alice", "read", "document", None)), ("handler", None)]


@pytest.mark.asyncio
async def test_async_only_guard_denies_with_generic_body_and_no_headers():
    private_reason = "secret-internal-policy-rule-abc"

    class Guard:
        async def evaluate_async(self, *_args):
            return SimpleNamespace(allowed=False, reason=private_reason, rule_id="private-rule")

    denial = await require_access(Guard(), _build_env)(object())
    assert denial.status_code == 403
    assert json.loads(denial.body) == {"detail": "Forbidden"}
    assert private_reason.encode() not in denial.body
    assert "x-rbacx-reason" not in denial.headers


@pytest.mark.asyncio
async def test_explicit_headers_do_not_change_generic_denial_body():
    private_reason = "private-diagnostic-reason"

    class Guard:
        async def evaluate_async(self, *_args):
            return SimpleNamespace(allowed=False, reason=private_reason)

    denial = await require_access(Guard(), _build_env, add_headers=True)(object())
    assert denial.status_code == 403
    assert json.loads(denial.body) == {"detail": "Forbidden"}
    assert denial.headers["x-rbacx-reason"] == private_reason


@pytest.mark.asyncio
async def test_legacy_sync_evaluator_runs_off_event_loop():
    event_loop_thread = threading.get_ident()
    observed = []

    class Guard:
        def evaluate_sync(self, *_args):
            observed.append(threading.get_ident())
            return SimpleNamespace(allowed=True)

    assert await require_access(Guard(), _build_env)(object()) is None
    assert observed and observed[0] != event_loop_thread


@pytest.mark.asyncio
async def test_sync_evaluator_does_not_block_loop():
    started = threading.Event()
    release = threading.Event()

    class Guard:
        def evaluate_sync(self, *_args):
            started.set()
            if not release.wait(5):
                raise TimeoutError("synchronous evaluation did not resume")
            return SimpleNamespace(allowed=True)

    task = asyncio.create_task(require_access(Guard(), _build_env)(object()))
    try:
        assert await asyncio.to_thread(started.wait, 2)
        reached = asyncio.Event()
        asyncio.get_running_loop().call_soon(reached.set)
        await asyncio.wait_for(reached.wait(), timeout=0.5)
    finally:
        release.set()
    assert await task is None


@pytest.mark.asyncio
async def test_async_is_allowed_fallback_and_coroutine_legacy_callable():
    class AsyncAllowed:
        async def is_allowed_async(self, *_args):
            return True

    class LegacyAsyncAllowed:
        async def is_allowed(self, *_args):
            return True

    assert await require_access(AsyncAllowed(), _build_env)(object()) is None
    assert await require_access(LegacyAsyncAllowed(), _build_env)(object()) is None


@pytest.mark.asyncio
async def test_sync_is_allowed_fallback_offloads_and_unknown_guard_denies():
    caller_thread = threading.get_ident()
    observed = []

    class SyncAllowed:
        def is_allowed_sync(self, *_args):
            observed.append(threading.get_ident())
            return True

    class LegacyAllowed:
        def is_allowed(self, *_args):
            return True

    assert await require_access(SyncAllowed(), _build_env)(object()) is None
    assert len(observed) == 1 and observed[0] != caller_thread
    assert await require_access(LegacyAllowed(), _build_env)(object()) is None
    denial = await require_access(object(), _build_env)(object())
    assert denial.status_code == 403
    assert json.loads(denial.body) == {"detail": "Forbidden"}


@pytest.mark.asyncio
async def test_evaluator_error_never_calls_protected_handler():
    called = False

    class BrokenGuard:
        async def evaluate_async(self, *_args):
            raise RuntimeError("internal-implementation-secret")

    @require_access(BrokenGuard(), _build_env)
    async def protected(_request):
        nonlocal called
        called = True

    with pytest.raises(RuntimeError, match="internal-implementation-secret"):
        await protected(object())
    assert not called


@pytest.mark.asyncio
async def test_sync_custom_wrapper_returning_coroutine_is_awaited():
    class Guard:
        def evaluate_async(self, *_args):
            async def decision():
                return SimpleNamespace(allowed=True)

            return decision()

    assert await require_access(Guard(), _build_env)(object()) is None


@pytest.mark.asyncio
async def test_no_reason_with_opt_in_headers_keeps_headers_empty():
    class Guard:
        async def evaluate_async(self, *_args):
            return SimpleNamespace(allowed=False, reason=None)

    denial = await require_access(Guard(), _build_env, add_headers=True)(object())
    assert denial.status_code == 403
    assert "x-rbacx-reason" not in denial.headers
    assert json.loads(denial.body) == {"detail": "Forbidden"}


@pytest.mark.asyncio
async def test_async_endpoint_returns_real_asgi_denial_without_running_handler():
    calls = []

    class Guard:
        async def evaluate_async(self, *_args):
            return SimpleNamespace(allowed=False, reason="private")

    @require_access(Guard(), _build_env)
    async def protected(_request):
        calls.append("called")
        return "ok"

    denial = await protected(object())
    assert denial.status_code == 403
    assert json.loads(denial.body) == {"detail": "Forbidden"}
    assert calls == []


@pytest.mark.asyncio
async def test_real_guard_uses_async_evaluator_for_matching_policy():
    from rbacx import Action, Context, Guard, Resource, Subject

    policy = {
        "algorithm": "deny-overrides",
        "rules": [
            {
                "id": "allow_doc_read",
                "effect": "permit",
                "actions": ["read"],
                "resource": {"type": "document"},
            }
        ],
    }
    guard = Guard(policy)

    def builder(_request):
        return Subject(id="alice"), Action("read"), Resource(type="document"), Context()

    assert await require_access(guard, builder)(object()) is None
