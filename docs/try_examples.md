# Running the examples (Django, DRF, FastAPI, Flask, Litestar)

This guide covers the web demo apps. Other runnable scripts live under `examples/` (see below).

**Security:** request headers such as `X-Role` and `X-User` are untrusted in
production; demo apps use them solely to simulate authentication. Never
publish these demos as production authorization services.

- `examples/django_demo` — plain Django
- `examples/drf_demo` — Django REST Framework
- `examples/fastapi_demo` — FastAPI
- `examples/flask_demo` — Flask
- `examples/litestar_demo` — Litestar

## Get the demo sources and install dependencies

The `examples/`, `deploy/` and `bench/` folders live **in the GitHub
repository**, not inside the published PyPI wheel. Clone the repository and
run all commands below from its root:

```bash
git clone https://github.com/Cheater121/rbacx.git
cd rbacx
python -m pip install -e ".[examples,ai,rebac-openfga,rebac-spicedb]"
```

Alternatively, after cloning, install a published `rbacx` distribution and
only the extras required by the demo you want to run. These applications are
**development demonstrations** and not deployment templates for production.

---

## Django (`examples/django_demo`)

```bash
python examples/django_demo/manage.py migrate
python examples/django_demo/manage.py runserver 127.0.0.1:8000
# Test:
curl -i http://127.0.0.1:8000/health
curl -i http://127.0.0.1:8000/doc
```

**Endpoints**
- `GET /health` → `{"ok": true}`
- `GET /doc` → JSON decision result:
  - Allowed: `{ "allowed": true, "docs": ["doc-1", "doc-2"] }`
  - Denied: HTTP 403, returned by the Django authorization decorator (the view body is not executed)

The demo uses a tiny in-repo guard (see `rbacx_demo/rbacx_factory.py`). The `docs` view normalizes a decision-like object and returns JSON accordingly.

---

## Django REST Framework (`examples/drf_demo`)

```bash
python examples/drf_demo/manage.py migrate
python examples/drf_demo/manage.py runserver 127.0.0.1:8001
# Test:
curl -i http://127.0.0.1:8001/docs
```

**Endpoint**
- `GET /docs` → `{ "ok": true }` on success

Access control is enforced with `rbacx.adapters.drf.make_permission(guard, build_env)`, see `docsapp/views.py`. The example policy in `docsapp/policy.json` permits `read` on resources of type `"doc"`.

---

## FastAPI (`examples/fastapi_demo`)

```bash
uvicorn examples.fastapi_demo.app:app --reload --port 8002
# Test:
curl -i http://127.0.0.1:8002/ping
curl -i http://127.0.0.1:8002/doc
```

**Endpoints**
- `GET /ping` → `{"pong": true}`
- `GET /doc`  → `{"ok": true}` on success

The dependency `require_access(guard, build_env, add_headers=True)` checks access before the handler. `build_env` reads `X-User` (optional) and constructs: `Subject(id, roles=["user"])`, `Action("read")`, `Resource(type="doc")`, `Context()`.

---

## Flask (`examples/flask_demo`)

```bash
flask --app examples/flask_demo/app.py run --port 8003
# Test:
curl -i http://127.0.0.1:8003/ping
curl -i http://127.0.0.1:8003/doc
```

**Endpoints**
- `GET /ping` → `{"pong": true}`
- `GET /doc` → protected by `@require_access(...)`

`build_env` also reads the optional `X-User` header and sets roles to `["user"]`.

---

## Litestar (`examples/litestar_demo`)

```bash
uvicorn examples.litestar_demo.app:app --reload --port 8004
# (optional structured logs)
# uvicorn app:app --reload --port 8004 --log-config ../logging/uvicorn_logging_json.yml

# Test:
curl -i http://127.0.0.1:8004/health
curl -i http://127.0.0.1:8004/docs/1
```

**Lifecycle:** Litestar's `on_startup` / `on_shutdown` hooks are parameterless
wrappers around `HotReloader.start()` / `.stop()`. Do not pass these methods
directly as hooks: Litestar may supply its app instance in place of their
optional `interval` / `timeout` arguments.

**Endpoints**
- `GET /health` → `{"ok": true}`
- `GET /docs/{doc_id}` → returns a JSON object with `{"allowed": <bool>}` computed by the guard, see `get_doc` handler. The resource type is `"doc"`.

---

## AI-assisted FastAPI (`examples/ai_fastapi_demo`)

Demonstrates how to pass FastAPI's auto-generated OpenAPI schema to the AI
Policy Authoring System so the LLM produces a matching rbacx policy
automatically — no manual JSON authoring needed.

```bash
pip install "rbacx[ai]" fastapi uvicorn

export RBACX_AI_API_KEY="sk-..."
export RBACX_AI_MODEL="gpt-4o"            # optional
export RBACX_AI_BASE_URL=""               # optional, e.g. OpenRouter

uvicorn examples.ai_fastapi_demo.app:app --reload --port 8010
```

**Endpoints**

- `GET /ping` → health check (no auth)
- `GET /policy` → returns 404 by default; enable only with `RBACX_DEMO_SHOW_POLICY=1` for local debugging
- `GET /documents` → viewer role or higher
- `GET /documents/{id}` → viewer role or higher
- `POST /documents` → editor role or higher
- `GET /reports/monthly` → admin only

**Test:**

```bash
curl http://127.0.0.1:8010/policy  # 404 unless RBACX_DEMO_SHOW_POLICY=1
curl -H "X-Role: viewer" http://127.0.0.1:8010/documents            # 200
curl -H "X-Role: viewer" -X POST http://127.0.0.1:8010/documents    # 403
curl -H "X-Role: editor" -X POST http://127.0.0.1:8010/documents    # 200
curl -H "X-Role: admin"  http://127.0.0.1:8010/reports/monthly      # 200
```

If `RBACX_AI_API_KEY` is not set the app starts with a built-in fallback
policy so it remains fully functional without an LLM configured. Generated
policies must also pass trusted `SecurityCase` assertions; a rejected policy
never replaces the fallback. `X-Role` is **not authentication**. A request without `X-Role`
has no demo roles and is denied for protected routes. Debug
policy disclosure is disabled by default (do not enable on public interfaces).

---

## Async Django (`examples/async_django_demo`)

```bash
uvicorn async_rbacx_demo.asgi:application --port 8005 --reload   --app-dir examples/async_django_demo
# Test:
curl http://127.0.0.1:8005/health
curl http://127.0.0.1:8005/doc                        # 403 — viewer role
curl -H "X-Role: editor" http://127.0.0.1:8005/doc    # 200 — editor allowed
curl -H "X-Role: admin"  http://127.0.0.1:8005/doc    # 200 — admin allowed
curl -H "X-Role: admin"  http://127.0.0.1:8005/doc/admin  # 200 — admin only
```

**Endpoints**

- `GET /health` → `{"ok": true}` (no auth)
- `GET /doc` → allowed for `admin` and `editor` roles
- `GET /doc/admin` → allowed for `admin` only

Uses `AsyncRbacxDjangoMiddleware`, `async_require_access`, and
`AsyncTraceIdMiddleware`.  The `X-Role` header simulates authentication —
replace with real Django auth in production.  The policy uses the `roles`
shorthand instead of a verbose `hasAny` condition.

---

## Notes

- Authorization failures generally return **403** with a short JSON body. If your decision includes an **authentication challenge** (e.g., MFA required), returning **401** with an appropriate `WWW-Authenticate` or custom challenge header may be more appropriate. See **Mapping Decision reasons to HTTP responses**.
- FastAPI, Flask and the synchronous Django demo read `X-User`; DRF uses `request.user`; the async Django demo accepts `X-Role` purely for illustration.


### YAML policies

You can also try YAML policies:

```bash
rbacx lint --policy examples/policies/ok_policy.yaml
rbacx lint --policy examples/policies/bad_policy.yaml
```

### Standalone policy and ReBAC scripts

From the repository root (with RBACX installed):

```bash
python examples/basic_quickstart.py
python examples/conditions_time.py
python examples/hotreload_file.py
python examples/policyset.py
python examples/rebac/rebac_local_demo.py
python examples/rebac/rebac_local_demo_with_helper.py
python examples/rebac/rebac_more_realistic_demo.py
```

`conditions_time.py` passes a timezone-aware `datetime` as a request attribute,
as required by RBACX 2.0.0 strict comparisons. The example policy itself
uses JSON-compatible ISO-8601 timestamp literals.

The standalone AI demo requires `RBACX_AI_API_KEY` and a user-provided
`openapi.json`; it will not contact an LLM without the environment variable.
