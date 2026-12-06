# Web framework adapters

RBACX ships simple adapters for popular Python web frameworks.
They all follow the same conventions:

- **EnvBuilder** builds `(Subject, Action, Resource, Context)` from the framework request/scope.
- **Async frameworks use async adapters** (`evaluate_async` under the hood).
- **Sync frameworks use sync adapters** (`evaluate_sync`).
- By default, **do not leak reasons**. If you need diagnostics, pass `add_headers=True` and read:
  - `X-RBACX-Reason`
  - `X-RBACX-Rule`
  - `X-RBACX-Policy`

See runnable apps in `examples/`.

---

## Framework-agnostic ASGI middleware

`rbacx.adapters.asgi.RbacxMiddleware` **defaults to `mode="enforce"`**.
In this mode, `build_env` is **required** and must be callable. An absent
builder (or an unknown `mode`) raises `ValueError` during middleware setup;
requests will never silently bypass authorization because of missing
configuration. HTTP access checks use `Guard.evaluate_async()`.

```python
from rbacx import Action, Context, Guard, Resource, Subject
from rbacx.adapters.asgi import RbacxMiddleware

# asgi_app is your existing ASGI application.
guard = Guard({"rules": []})  # no access until a policy grants it

def build_env(scope):
    headers = dict(scope.get("headers", []))
    user_id = headers.get(b"x-user", b"anonymous").decode("utf-8")
    return (
        Subject(id=user_id),
        Action(scope.get("method", "GET").lower()),
        Resource(type="endpoint", id=scope.get("path", "/")),
        Context(),
    )

app = RbacxMiddleware(asgi_app, guard=guard, build_env=build_env)
```

If another component will enforce authorization, use **explicit injection-only**
mode: `RbacxMiddleware(asgi_app, guard=guard, mode="inject")`.
This only puts `scope["rbacx_guard"]` in the ASGI scope: it does not check access.

**Scope:** only HTTP requests are enforced by this middleware. WebSocket and
other non-HTTP ASGI scopes receive the injected guard but must be authorized
separately. An exception while building the environment or checking a decision
propagates without running the downstream application; configure your ASGI
server's exception handling as appropriate.

---

## FastAPI (dependency)

```python
from fastapi import FastAPI, Depends, Request
from rbacx import Guard, Subject, Resource, Action, Context
from rbacx.adapters.fastapi import require_access


policy = {"algorithm": "deny-overrides", "rules": [
    {"id": "doc_read", "effect": "permit", "actions": ["read"], "resource": {"type": "doc"}}
]}
guard = Guard(policy)

def build_env(request: Request):
    uid = request.headers.get("x-user", "anonymous")
    return Subject(id=uid, roles=["user"]), Action("read"), Resource(type="doc"), Context()

app = FastAPI()

@app.get("/doc", dependencies=[Depends(require_access(guard, build_env, add_headers=True))])
async def doc():
    return {"ok": True}
```


### Batch access check (UI state)

Use `require_batch_access` to evaluate multiple actions in one call — ideal for
rendering UI elements (show/hide buttons) without N sequential requests:

```python
from rbacx.adapters.fastapi import require_batch_access
from rbacx import Subject

def build_subject(request: Request) -> Subject:
    role = request.headers.get("X-Role", "viewer")
    return Subject(id="user", roles=[role])

@app.get("/ui-state")
async def ui_state(
    decisions=Depends(
        require_batch_access(
            guard,
            [("read", "document"), ("write", "document"), ("delete", "document")],
            build_subject,
            timeout=2.0,  # optional deadline for the whole batch
        )
    )
):
    return {
        "can_read":   decisions[0].allowed,
        "can_write":  decisions[1].allowed,
        "can_delete": decisions[2].allowed,
    }
```

---

## Flask (decorator)

```python
from flask import Flask, request
from rbacx import Guard, Subject, Resource, Action, Context
from rbacx.adapters.flask import require_access


guard = Guard(policy)

def build_env(req):
    # use explicit req or implicit flask.request
    r = req or request
    uid = r.headers.get("x-user", "anonymous")
    return Subject(id=uid, roles=["user"]), Action("read"), Resource(type="doc"), Context()

app = Flask(__name__)

@app.get("/doc")
@require_access(guard, build_env, add_headers=True)
def doc():
    return {"ok": True}
```

---

## Starlette (decorator)

```python
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from rbacx import Guard, Subject, Resource, Action, Context
from rbacx.adapters.starlette import require_access


guard = Guard(policy)

def build_env(request: Request):
    uid = request.headers.get("x-user", "anonymous")
    return Subject(id=uid, roles=["user"]), Action("read"), Resource(type="doc"), Context()

app = Starlette()

@app.route("/doc")
@require_access(guard, build_env)
async def doc(request: Request):
    return JSONResponse({"ok": True})
```

**Starlette authorization.** `require_access()` uses
`await guard.evaluate_async(...)` for native `Guard` instances. Older custom
checkers exposing only `evaluate_sync`, `is_allowed_sync`, or a synchronous
`is_allowed` function run in a worker thread rather than blocking Starlette's
event loop. Custom async checkers may implement `is_allowed_async` as an
alternative to `evaluate_async`.

On denial, both decorated endpoints and dependency-style checks return HTTP
`403` with the same generic JSON body: `{"detail": "Forbidden"}`. Internal
policy reasons are **never** included in the response body. The default
`add_headers=False` emits no diagnostic reason; setting `add_headers=True`
explicitly enables `X-RBACX-Reason` for debugging. Do not enable that option
on untrusted/public endpoints when policy reasons contain sensitive details.
Exceptions during evaluation propagate and do not execute the protected
handler.

For a plain dependency-style call (without the decorator), inspect the
returned response (or `None` when allowed):

```python
check_access = require_access(guard, build_env)
# In a custom async request handler:
denial = await check_access(request)
if denial is not None:
    return denial
```

---

## Litestar (middleware)

```python
from litestar import Litestar, get
from litestar.middleware import DefineMiddleware
from rbacx import Guard, Subject, Resource, Action, Context
from rbacx.adapters.litestar import RBACXMiddleware


guard = Guard(policy)

def build_env(scope):
    uid = dict(scope.get("headers", [])).get(b"x-user", b"anonymous").decode("latin1")
    return Subject(id=uid, roles=["user"]), Action("read"), Resource(type="doc"), Context()

@get("/doc")
async def doc() -> dict:
    return {"ok": True}

app = Litestar(
    route_handlers=[doc],
    middleware=[DefineMiddleware(RBACXMiddleware, guard=guard, build_env=build_env, add_headers=True)],
)
```

---

## Django async (ASGI, Django 4.1+)

For Django applications running under ASGI (uvicorn, daphne), use the async
variants to avoid blocking the event loop:

Both `AsyncRbacxDjangoMiddleware` and `AsyncTraceIdMiddleware` expose their
coroutine behavior through supported public APIs: `inspect.markcoroutinefunction`
(Python 3.12+) or `asgiref.sync.markcoroutinefunction` (Python 3.10–3.11).
The latter is installed with Django; importing RBACX without Django does not
require `asgiref`. No private `asyncio.coroutines` internals are used.

```python
# settings.py
RBACX_GUARD_FACTORY = "myapp.rbacx.build_guard"
MIDDLEWARE = [
    "rbacx.adapters.django.trace.AsyncTraceIdMiddleware",
    "rbacx.adapters.django.middleware.AsyncRbacxDjangoMiddleware",
    # ...
]
```

```python
from rbacx import Subject, Resource, Action, Context
from rbacx.adapters.django.decorators import async_require_access

def build_env(request):
    uid = getattr(getattr(request, "user", None), "id", None) or "anonymous"
    return Subject(id=str(uid), roles=["user"]), Action("read"), Resource(type="doc"), Context()

@async_require_access(build_env, add_headers=True)
async def doc(request):
    ...
```

---

## Django (decorator + middleware)

Enable the middleware to inject a Guard:

```python
# settings.py
RBACX_GUARD_FACTORY = "rbacx_demo.rbacx_factory.build_guard"
MIDDLEWARE = [
    # ...
    "rbacx.adapters.django.middleware.RbacxDjangoMiddleware",
]
```

Use the decorator:

```python
from rbacx import Subject, Resource, Action, Context
from rbacx.adapters.django.decorators import require_access

def build_env(request):
    uid = getattr(getattr(request, "user", None), "id", None) or "anonymous"
    return Subject(id=str(uid), roles=["user"]), Action("read"), Resource(type="doc"), Context()

@require_access(build_env, add_headers=True)
def doc(request):
    ...
```

---

## Django REST Framework (permission)

```python
from rest_framework.views import APIView
from rest_framework.response import Response
from rbacx import Guard, Subject, Resource, Action, Context
from rbacx.adapters.drf import make_permission


guard = Guard(policy)

def build_env(request):
    uid = getattr(getattr(request, "user", None), "username", None) or "anonymous"
    return Subject(id=uid, roles=["user"]), Action("read"), Resource(type="doc"), Context()

RBACXPermission = make_permission(guard, build_env, add_headers=True)

# Optionally attach headers on 403:
# REST_FRAMEWORK = {"EXCEPTION_HANDLER": "rbacx.adapters.drf.rbacx_exception_handler"}

class DocsView(APIView):
    permission_classes = [RBACXPermission]
    def get(self, request):
        return Response({"ok": True})
```
