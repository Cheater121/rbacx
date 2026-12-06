import asyncio
import importlib
import inspect
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, ParamSpec, TypeVar

from ._common import EnvBuilder

P = ParamSpec("P")
T = TypeVar("T")

# ---- Optional Starlette imports (type-checker safe) ----
if TYPE_CHECKING:
    # Do NOT import starlette.* here – mypy would error if it's not installed.
    # Provide minimal typing-only aliases to keep annotations happy.
    _ASGIJSONResponse: Any = None
    run_in_threadpool: Callable[..., Any]
else:
    # Runtime: try to import Starlette pieces; fall back gracefully.
    try:
        _ASGIJSONResponse = importlib.import_module("starlette.responses").JSONResponse  # type: ignore[attr-defined]
    except Exception:
        _ASGIJSONResponse = None  # type: ignore[assignment]

    try:
        run_in_threadpool = importlib.import_module("starlette.concurrency").run_in_threadpool  # type: ignore[attr-defined]
    except Exception:

        async def run_in_threadpool(func: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:  # type: ignore[no-redef]
            # Starlette is optional, but synchronous handlers must still run off-loop.
            return await asyncio.to_thread(func, *args, **kwargs)


# Module-level JSONResponse that tests may monkeypatch
JSONResponse: Callable[..., Any] | None = _ASGIJSONResponse  # may be replaced in tests


def _coerce_asgi_json_response(
    data: Any,
    status_code: int,
    headers: dict[str, str] | None = None,
):
    # If Starlette is absent, use whatever JSONResponse was patched to (tests can inject a stub)
    if _ASGIJSONResponse is None:
        if JSONResponse is None:
            raise RuntimeError("JSONResponse is not available")
        return JSONResponse(data, status_code=status_code, headers=headers)
    return _ASGIJSONResponse(data, status_code=status_code, headers=headers)


async def _call_guard(method: Callable[..., Any], env: tuple[Any, Any, Any, Any]) -> Any:
    """Use native async guard APIs; offload legacy synchronous methods."""
    if inspect.iscoroutinefunction(method):
        return await method(*env)
    result = await asyncio.to_thread(method, *env)
    # Some custom wrappers are synchronous functions returning awaitables.
    if inspect.isawaitable(result):
        return await result
    return result


async def _eval_guard(
    guard: Any, env: tuple[Any, Any, Any, Any]
) -> tuple[bool, str | None, str | None, str | None]:
    """Prefer the async decision API, preserving legacy synchronous guards."""
    for name in ("evaluate_async", "evaluate_sync"):
        method = getattr(guard, name, None)
        if callable(method):
            decision = await _call_guard(method, env)
            return (
                bool(getattr(decision, "allowed", False)),
                getattr(decision, "reason", None),
                getattr(decision, "rule_id", None),
                getattr(decision, "policy_id", None),
            )

    for name in ("is_allowed_async", "is_allowed_sync", "is_allowed"):
        method = getattr(guard, name, None)
        if callable(method):
            return bool(await _call_guard(method, env)), None, None, None

    # An unrecognized guard must never authorize a request by default.
    return False, None, None, None


def _deny_headers(reason: str | None, add_headers: bool) -> dict[str, str]:
    if not add_headers:
        return {}
    headers: dict[str, str] = {}
    if reason:
        headers["X-RBACX-Reason"] = str(reason)
    return headers


def require_access(
    guard: Any,
    build_env: EnvBuilder,
    add_headers: bool = False,
) -> Callable[..., Any]:
    """
    Starlette adapter that works both:
      - as a decorator on an endpoint (returns an async endpoint)
      - as a dependency-like callable: `dep = require_access(...); await dep(request)`
    """

    async def _dependency(request: Any):
        env = build_env(request)
        allowed, reason, _rule_id, _policy_id = await _eval_guard(guard, env)
        if allowed:
            return None
        payload = {"detail": "Forbidden"}
        hdrs = _deny_headers(reason, add_headers)
        if JSONResponse is None:
            return _coerce_asgi_json_response(payload, 403, headers=hdrs)
        return JSONResponse(payload, status_code=403, headers=hdrs)

    def _decorator_or_dependency(arg: Any):
        # If arg looks like a Starlette handler (callable), act as decorator.
        if callable(arg):
            handler = arg
            is_async = bool(getattr(handler, "__code__", None) and handler.__code__.co_flags & 0x80)

            if is_async:

                async def _endpoint_async(request: Any):
                    deny = await _dependency(request)
                    if deny is not None:
                        # If deny is not ASGI-callable, coerce
                        if not callable(deny):
                            return _coerce_asgi_json_response(
                                getattr(deny, "data", {"detail": "Forbidden"}),
                                getattr(deny, "status_code", 403),
                                getattr(deny, "headers", None),
                            )
                        return deny
                    return await handler(request)

                return _endpoint_async

            async def _endpoint_sync(request: Any):
                deny = await _dependency(request)
                if deny is not None:
                    if not callable(deny):
                        return _coerce_asgi_json_response(
                            getattr(deny, "data", {"detail": "Forbidden"}),
                            getattr(deny, "status_code", 403),
                            getattr(deny, "headers", None),
                        )
                    return deny
                return await run_in_threadpool(handler, request)

            return _endpoint_sync

        # Otherwise, act as dependency: expect `request` and return a denial response or None.
        return _dependency(arg)

    return _decorator_or_dependency
