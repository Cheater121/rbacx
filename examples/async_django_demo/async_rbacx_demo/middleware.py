"""Demo-only middleware: reads X-Role header and attaches a fake subject."""

from rbacx.adapters.django._async import mark_async_callable


class XRoleDemoMiddleware:
    """Reads ``X-Role`` request header and stores it on the request.

    In a real app this would be replaced by Django's authentication
    middleware.  Here we just expose the header so ``build_env`` in
    views.py can construct a ``Subject`` with the requested role.
    """

    async_capable = True
    sync_capable = False

    def __init__(self, get_response):
        self.get_response = get_response
        # Django must recognize an instance with async __call__ as async-capable.
        # Use the public compatibility helper (Python 3.10 through 3.13).
        mark_async_callable(self)

    async def __call__(self, request):
        role = (
            getattr(request, "headers", {}).get("X-Role")
            or request.META.get("HTTP_X_ROLE")
            or "viewer"
        )
        request.demo_role = role
        return await self.get_response(request)
