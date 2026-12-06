"""Regressions for the lock/join lifecycle of HotReloader (architecture fix 5.8)."""

import threading

from rbacx import Guard
from rbacx.policy.loader import HotReloader


def _reloader() -> HotReloader:
    # These tests cover thread lifecycle only; no policy source calls are needed.
    return HotReloader(Guard({}), object(), initial_load=True)


def test_stop_releases_internal_lock_before_joining_worker():
    """The worker must be able to acquire the lock while stop is joining it."""
    reloader = _reloader()
    could_acquire_lock = []

    class Worker:
        def join(self, timeout=None):
            reached = threading.Event()

            def worker():
                # last_etag acquires the same RLock used by stop().
                reloader.last_etag  # noqa: B018
                reached.set()

            probe = threading.Thread(target=worker, daemon=True)
            probe.start()
            could_acquire_lock.append(reached.wait(0.35))
            probe.join(timeout=0.5)

        def is_alive(self):
            return False

    reloader._thread = Worker()
    reloader.stop(timeout=0.5)

    assert could_acquire_lock == [True]
    assert reloader._thread is None
    assert reloader._stop_event.is_set()


def test_stop_from_own_background_thread_does_not_join_itself():
    """A stop request issued by the worker must not attempt self-join."""
    reloader = _reloader()
    errors = []

    def worker():
        try:
            reloader.stop(timeout=0.5)
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    reloader._thread = thread
    thread.start()
    thread.join(timeout=1.5)

    assert not thread.is_alive()
    assert errors == []
    assert reloader._stop_event.is_set()
    # The next call can clean up the completed thread's handle.
    reloader.stop(timeout=0.5)
    assert reloader._thread is None


def test_stop_does_not_clear_newer_thread_created_during_join():
    """An earlier stop cannot erase the handle for a replacement worker."""
    reloader = _reloader()

    class Replacement:
        def is_alive(self):
            return True

    replacement = Replacement()

    class OldWorker:
        def join(self, timeout=None):
            with reloader._lock:
                reloader._thread = replacement

        def is_alive(self):
            return False

    reloader._thread = OldWorker()
    reloader.stop(timeout=0.5)
    assert reloader._thread is replacement


def test_stop_timeout_keeps_live_thread_and_later_stop_cleans_up():
    """Timed-out joins must not lose the active worker handle."""
    reloader = _reloader()

    class Worker:
        def __init__(self):
            self.running = True
            self.joins = []

        def join(self, timeout=None):
            self.joins.append(timeout)

        def is_alive(self):
            return self.running

    worker = Worker()
    reloader._thread = worker
    reloader.stop(timeout=0.01)
    assert reloader._thread is worker

    worker.running = False
    reloader.stop(timeout=None)
    assert reloader._thread is None
    assert worker.joins == [0.01, None]
