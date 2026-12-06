"""Public coroutine markers for Django's optional async middleware.

Python 3.12+ exposes ``inspect.markcoroutinefunction``. For Python 3.10/3.11,
``asgiref.sync`` provides the public compatibility helper required by Django.
This module is importable even when the optional Django extra is absent.
"""

import inspect
from importlib import import_module
from typing import Any


def mark_async_callable(obj: Any) -> None:
    """Make an async ``__call__`` instance recognizable as a coroutine callable."""
    marker = getattr(inspect, "markcoroutinefunction", None)
    if marker is None:
        # Installed alongside Django, but not required merely to import RBACX.
        marker = import_module("asgiref.sync").markcoroutinefunction
    marker(obj)
