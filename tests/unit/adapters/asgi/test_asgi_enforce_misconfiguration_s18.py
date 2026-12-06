"""S18: ASGI policy enforcement must never silently become injection-only."""

from types import SimpleNamespace

import pytest

from rbacx.adapters.asgi import RbacxMiddleware


async def _inner_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"ok"})


class _Guard:
    def __init__(self, *, allowed=True):
        self.allowed = allowed
        self.calls = 0

    async def evaluate_async(self, *args):
        self.calls += 1
        return SimpleNamespace(allowed=self.allowed)


@pytest.mark.parametrize("mode", ["enforce", None])
def test_default_and_explicit_enforce_require_builder(mode):
    kwargs = {} if mode is None else {"mode": mode}
    with pytest.raises(ValueError, match="build_env"):
        RbacxMiddleware(_inner_app, guard=_Guard(), **kwargs)


@pytest.mark.parametrize("bad_builder", [False, {}, 123, "builder"])
def test_enforce_rejects_non_callable_builder(bad_builder):
    with pytest.raises(ValueError, match="build_env"):
        RbacxMiddleware(_inner_app, guard=_Guard(), mode="enforce", build_env=bad_builder)


@pytest.mark.parametrize("invalid_mode", ["", "disabled", "ENFORCE", None, False])
def test_invalid_mode_cannot_silently_disable_authorization(invalid_mode):
    with pytest.raises(ValueError, match="mode"):
        RbacxMiddleware(
            _inner_app,
            guard=_Guard(),
            mode=invalid_mode,
            build_env=lambda scope: ("sub", "act", "res", {}),
        )


@pytest.mark.asyncio
async def test_explicit_inject_remains_available_without_builder():
    guard = _Guard(allowed=False)
    mw = RbacxMiddleware(_inner_app, guard=guard, mode="inject")
    seen = []
    scope = {"type": "http"}

    async def send(message):
        seen.append(message)

    await mw(scope, None, send)
    assert scope["rbacx_guard"] is guard
    assert seen[0]["status"] == 200
    assert guard.calls == 0


@pytest.mark.asyncio
async def test_default_enforce_does_not_skip_deny_when_builder_provided():
    guard = _Guard(allowed=False)
    mw = RbacxMiddleware(
        _inner_app,
        guard=guard,
        build_env=lambda scope: ("sub", "act", "res", {}),
    )
    seen = []

    async def send(message):
        seen.append(message)

    await mw({"type": "http"}, None, send)
    assert seen[0]["status"] == 403
    assert guard.calls == 1


@pytest.mark.asyncio
async def test_enforce_only_checks_http_scopes():
    guard = _Guard(allowed=False)
    seen = []

    async def websocket_app(scope, receive, send):
        assert scope["rbacx_guard"] is guard
        seen.append(scope["type"])

    mw = RbacxMiddleware(
        websocket_app,
        guard=guard,
        build_env=lambda scope: ("sub", "act", "res", {}),
    )
    await mw({"type": "websocket"}, None, None)
    assert seen == ["websocket"]
    assert guard.calls == 0


@pytest.mark.asyncio
async def test_builder_errors_cannot_pass_request_to_app():
    invoked = False

    async def inner(scope, receive, send):
        nonlocal invoked
        invoked = True

    def exploding_builder(scope):
        raise RuntimeError("no identity")

    mw = RbacxMiddleware(inner, guard=_Guard(), build_env=exploding_builder)
    with pytest.raises(RuntimeError, match="no identity"):
        await mw({"type": "http"}, None, None)
    assert not invoked


@pytest.mark.asyncio
async def test_guard_errors_cannot_pass_request_to_app():
    invoked = False

    async def inner(scope, receive, send):
        nonlocal invoked
        invoked = True

    class ExplodingGuard:
        async def evaluate_async(self, *args):
            raise RuntimeError("provider failure")

    mw = RbacxMiddleware(inner, guard=ExplodingGuard(), build_env=lambda s: (1, 2, 3, 4))
    with pytest.raises(RuntimeError, match="provider failure"):
        await mw({"type": "http"}, None, None)
    assert not invoked


@pytest.mark.asyncio
async def test_builder_removed_after_initialization_does_not_bypass_enforcement():
    invoked = False

    async def inner(scope, receive, send):
        nonlocal invoked
        invoked = True

    mw = RbacxMiddleware(inner, guard=_Guard(), build_env=lambda s: (1, 2, 3, 4))
    mw.build_env = None
    with pytest.raises(RuntimeError, match="build_env"):
        await mw({"type": "http"}, None, None)
    assert not invoked
