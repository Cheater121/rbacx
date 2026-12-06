import asyncio
import inspect
import logging
import math
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, ClassVar

from jsonschema.exceptions import ValidationError as JSONSchemaValidationError

from ..core.engine import Guard
from ..core.helpers import maybe_await
from ..core.ports import PolicySource
from ..store.file_store import FilePolicySource  # re-exported here for convenience

logger = logging.getLogger("rbacx.policy.loader")


@dataclass(frozen=True)
class ReloadDiagnostics:
    """Secret-free, point-in-time operational status for a policy source.

    ``policy_state`` is evaluated on access, so freshness expiry is visible
    even if no background poll has run. The counters are per HotReloader instance
    (they reset on process restart). No source URL, ETag, policy or exception text
    is included in this snapshot.
    """

    policy_state: str
    confirmations: int
    reloads: int
    errors: int
    consecutive_errors: int
    last_error_kind: str | None
    seconds_since_confirmation: float | None
    retry_after_seconds: float
    polling: bool


async def _call_source(method: Callable[[], Any]) -> Any:
    """Call a policy source without executing a synchronous method on the event loop.

    Native coroutine methods run on the calling event loop.  Ordinary methods
    (including HTTP/S3/file I/O) run in a worker thread.  A regular method may
    return an awaitable; in that case we await its result back on the loop.
    """
    if inspect.iscoroutinefunction(method):
        return await method()
    return await maybe_await(await asyncio.to_thread(method))


class HotReloader:
    """
    Unified, production-grade policy reloader.

    Features:
      - ETag-first logic for sources whose etag() probes the source.
      - Poll-by-load for sources with cached ETags (e.g. HTTPPolicySource), using
        conditional GET and skipping Guard updates when the ETag is unchanged.
      - Error suppression with exponential backoff + jitter to avoid log/IO storms.
      - Optional background polling loop with clean start/stop.
      - Backwards-compatible one-shot API aliases: refresh_if_needed()/poll_once().

    Notes:
      - If source.etag() returns None, we will attempt to load() and let the source decide.
      - Guard.set_policy(policy) is called only after a successful load().
      - This class is thread-safe for concurrent check_and_reload() calls.
      - By default, detected source I/O failures mark the Guard STALE and
        immediately deny authorization. Explicitly set
        ``on_source_error="keep_last_valid"`` to retain permits during an outage.
        ``max_staleness=None`` disables the independent time-based freshness
        deadline; production deployments using remote sources should set a
        finite positive limit based on their revocation requirements.

    Parameters:
      initial_load:
          Controls startup behavior.
          - False (default): prime ETag at construction time for sync callers,
            or asynchronously during the first check for async callers; the
            first check will NO-OP unless the policy changes.
          - True: do not prime ETag; the first check will load the current policy.
    """

    # Shared executor for check_and_reload() when called from a running event loop.
    # Created lazily on first use; reused across all HotReloader instances to avoid
    # spawning a new thread pool on every invocation.
    _executor: ClassVar[ThreadPoolExecutor | None] = None

    def __init__(
        self,
        guard: Guard,
        source: PolicySource,
        *,
        initial_load: bool = False,
        poll_interval: float | None = 5.0,
        backoff_min: float = 2.0,
        backoff_max: float = 30.0,
        jitter_ratio: float = 0.15,
        thread_daemon: bool = True,
        on_source_error: str = "deny",
        max_staleness: float | None = None,
    ) -> None:
        if max_staleness is not None and (
            isinstance(max_staleness, bool)
            or not isinstance(max_staleness, (int, float))
            or not math.isfinite(max_staleness)
            or max_staleness <= 0
        ):
            raise ValueError("max_staleness must be a finite positive number of seconds")
        self.max_staleness = float(max_staleness) if max_staleness is not None else None
        if on_source_error not in ("keep_last_valid", "deny"):
            raise ValueError("on_source_error must be 'keep_last_valid' or 'deny'")
        self.on_source_error = on_source_error
        self.guard = guard
        self.source = source
        self.poll_interval = poll_interval
        self.backoff_min = float(backoff_min)
        self.backoff_max = float(backoff_max)
        self.jitter_ratio = float(jitter_ratio)
        self.thread_daemon = bool(thread_daemon)

        self._initial_load = bool(initial_load)
        self._pending_etag_prime = False

        # Initial state: either "prime" ETag (legacy) or make the first check load.
        try:
            # With a freshness deadline, an upstream ETag alone cannot prove
            # that the Guard's bootstrap policy matches that revision. The
            # first poll must actually load and validate the source policy.
            if self._initial_load or self.max_staleness is not None:
                self._last_etag: str | None = None
            else:
                # IMPORTANT: do not call async etag() here (would create an un-awaited coroutine).
                etag_attr = getattr(self.source, "etag", None)
                if etag_attr is not None and not inspect.iscoroutinefunction(etag_attr):
                    # Construction cannot await an ETag probe.  If called from
                    # async code, defer the first probe to check_and_reload_async()
                    # instead of blocking the event loop with file/S3/network I/O.
                    try:
                        asyncio.get_running_loop()
                    except RuntimeError:
                        et = self.source.etag()  # synchronous startup compatibility
                        self._last_etag = et if isinstance(et, str) else None
                    else:
                        self._last_etag = None
                        self._pending_etag_prime = True
                else:
                    self._last_etag = None
        except Exception:
            self._last_etag = None

        self._suppress_until: float = 0.0
        self._backoff: float = self.backoff_min
        self._last_reload_at: float | None = None
        self._last_error: Exception | None = None
        self._confirmations = 0
        self._reloads = 0
        self._errors = 0
        self._consecutive_errors = 0
        self._last_error_kind: str | None = None
        self._last_confirmation_monotonic: float | None = None

        # Concurrency primitives
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        if isinstance(self.guard, Guard) and self.max_staleness is not None:
            self.guard._configure_source_freshness(self.max_staleness)

    # Public API -------------------------------------------------------------

    def check_and_reload(self, *, force: bool = False) -> bool:
        """
        Perform a single reload check (sync wrapper over the async core).

        Args:
            force: If True, load/apply the policy regardless of ETag state.

        Returns:
            True if a new policy was loaded and applied; otherwise False.
        """
        # If no running loop in this thread: run the async core directly.
        try:
            asyncio.get_running_loop()
            loop_running = True
        except RuntimeError:
            loop_running = False

        if not loop_running:
            return asyncio.run(self.check_and_reload_async(force=force))

        # If an event loop is already running (e.g., under ASGI), run work in a helper thread.
        def _runner() -> bool:
            return asyncio.run(self.check_and_reload_async(force=force))

        if HotReloader._executor is None:
            HotReloader._executor = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="rbacx-reload"
            )
        fut = HotReloader._executor.submit(_runner)
        return fut.result()

    async def check_and_reload_async(self, *, force: bool = False) -> bool:
        """
        Async-aware reload check:
          - supports sync/async PolicySource.etag()/load() via _call_source
          - offloads synchronous source calls to asyncio worker threads
          - never holds the thread lock while awaiting
        """
        now = time.time()

        # Early-suppress fast path without holding the lock for long
        with self._lock:
            if now < self._suppress_until and not force:
                return False
            last_etag = self._last_etag

        try:
            if self._pending_etag_prime and not force:
                # Preserve the legacy "prime once, then compare" startup semantics
                # without performing synchronous I/O in an async constructor.
                primed_etag = await _call_source(self.source.etag)
                with self._lock:
                    if self._pending_etag_prime:
                        self._last_etag = primed_etag if isinstance(primed_etag, str) else None
                        self._pending_etag_prime = False
                    last_etag = self._last_etag

            if force:
                # Full load regardless of current ETag.
                policy = await _call_source(self.source.load)
                try:
                    new_etag_any = await _call_source(self.source.etag)
                    new_etag: str | None = new_etag_any if isinstance(new_etag_any, str) else None
                except Exception:
                    new_etag = None

                with self._lock:
                    self.guard.set_policy(policy)
                    if isinstance(self.guard, Guard):
                        self.guard.mark_source_available()
                    self._last_etag = new_etag
                    self._pending_etag_prime = False
                    self._last_reload_at = now
                    self._record_confirmation_locked(reloaded=True)
                logger.info("RBACX: policy force-loaded from %s", self._src_name())
                return True

            if getattr(self.source, "etag_requires_load", False):
                # For HTTPPolicySource, etag() reports the last downloaded version;
                # it does not contact the server. Poll via conditional GET instead.
                policy = await _call_source(self.source.load)
                etag_obj = await _call_source(self.source.etag)
                etag: str | None = etag_obj if isinstance(etag_obj, str) else None
                if etag is not None and etag == last_etag:
                    if not isinstance(self.guard, Guard) or self.guard.policy_state != "INVALID":
                        if isinstance(self.guard, Guard):
                            self.guard.mark_source_available()
                        self._record_confirmation()
                        return False
            else:
                # File/S3/custom sources can probe for a new ETag before loading.
                etag_obj = await _call_source(self.source.etag)
                etag = etag_obj if isinstance(etag_obj, str) else None
                if etag is not None and etag == last_etag:
                    if not isinstance(self.guard, Guard) or self.guard.policy_state != "INVALID":
                        if isinstance(self.guard, Guard):
                            self.guard.mark_source_available()
                        self._record_confirmation()
                        return False
                policy = await _call_source(self.source.load)

            with self._lock:
                self.guard.set_policy(policy)
                if isinstance(self.guard, Guard):
                    self.guard.mark_source_available()
                self._last_etag = etag
                self._pending_etag_prime = False
                self._last_reload_at = now
                self._record_confirmation_locked(reloaded=True)
            logger.info("RBACX: policy reloaded from %s", self._src_name())
            return True

        except (ValueError, JSONSchemaValidationError) as e:
            # Syntax/schema errors are invalid policy, NOT transient transport
            # failures. Guard.set_policy already marks INVALID when validation
            # fails; parse errors are classified here before set_policy.
            self._register_error(now, e, level="error", msg="RBACX: invalid policy")
        except FileNotFoundError as e:
            self._register_error(now, e, level="warning", msg="RBACX: policy not found: %s")
        except Exception as e:  # pragma: no cover
            self._register_error(now, e, level="error", msg="RBACX: policy reload error")

        return False

    # Backwards-compatible aliases
    def refresh_if_needed(self) -> bool:
        return self.check_and_reload()

    def poll_once(self) -> bool:
        return self.check_and_reload()

    def start(
        self,
        interval: float | None = None,
        *,
        initial_load: bool | None = None,
        force_initial: bool = False,
    ) -> None:
        """
        Start the background polling thread.

        Args:
            interval: seconds between checks; if None, uses self.poll_interval (or 5.0 fallback).
            initial_load: override constructor's initial_load just for this start().
                          If True, perform a synchronous load/check before starting the thread.
                          If False, skip any initial load.
                          If None, inherit the constructor setting.
            force_initial: if True and an initial load is requested, bypass the ETag check
                           for that initial load (equivalent to check_and_reload(force=True)).
        """
        with self._lock:
            if self._thread and self._thread.is_alive():
                return

            poll_iv = float(interval if interval is not None else (self.poll_interval or 5.0))
            self._stop_event.clear()

            # Optional synchronous initial check before the loop starts
            want_initial = self._initial_load if initial_load is None else bool(initial_load)
            if want_initial:
                # RLock allows re-entrancy here
                self.check_and_reload(force=force_initial)

            self._thread = threading.Thread(
                target=self._run_loop, args=(poll_iv,), daemon=self.thread_daemon
            )
            self._thread.start()

    def stop(self, timeout: float | None = 1.0) -> None:
        """Signal the polling worker to stop without joining under its lock.

        The worker also takes ``_lock`` during a poll. Waiting for it while
        holding that lock can deadlock during shutdown. Keep a snapshot of the
        thread and only clear it if another caller has not replaced it.
        """
        with self._lock:
            thread = self._thread
            if thread is None:
                return
            self._stop_event.set()

        # A worker may request its own shutdown (e.g. from a callback); it
        # cannot join itself. Its handle is cleaned up by a later stop/start.
        if thread is threading.current_thread():
            return

        thread.join(timeout=timeout)
        with self._lock:
            if self._thread is thread and not thread.is_alive():
                self._thread = None

    # Diagnostics ------------------------------------------------------------

    @property
    def diagnostics(self) -> ReloadDiagnostics:
        """Return a safe snapshot for health endpoints and metrics exporters.

        Source expiry is computed by Guard at decision/status read time, even
        when polling has stopped. Reading diagnostics does not fetch policies.
        """
        state = self.guard.policy_state if isinstance(self.guard, Guard) else "UNKNOWN"
        now = time.monotonic()
        with self._lock:
            last = self._last_confirmation_monotonic
            return ReloadDiagnostics(
                policy_state=state,
                confirmations=self._confirmations,
                reloads=self._reloads,
                errors=self._errors,
                consecutive_errors=self._consecutive_errors,
                last_error_kind=self._last_error_kind,
                seconds_since_confirmation=max(0.0, now - last) if last is not None else None,
                retry_after_seconds=max(0.0, self._suppress_until - time.time()),
                polling=self._thread is not None and self._thread.is_alive(),
            )

    @property
    def last_etag(self) -> str | None:
        with self._lock:
            return self._last_etag

    @property
    def last_reload_at(self) -> float | None:
        with self._lock:
            return self._last_reload_at

    @property
    def last_error(self) -> Exception | None:
        with self._lock:
            return self._last_error

    @property
    def suppressed_until(self) -> float:
        with self._lock:
            return self._suppress_until

    # Internals --------------------------------------------------------------

    def _record_confirmation_locked(self, *, reloaded: bool = False) -> None:
        """Update counters after a trustworthy successful source confirmation.

        Caller holds ``_lock`` (also an RLock for nested calls).
        """
        self._confirmations += 1
        if reloaded:
            self._reloads += 1
        self._last_confirmation_monotonic = time.monotonic()
        self._consecutive_errors = 0
        self._last_error_kind = None
        self._last_error = None
        self._backoff = self.backoff_min
        self._suppress_until = 0.0

    def _record_confirmation(self) -> None:
        with self._lock:
            # With initial_load=False a primed ETag may match while the Guard
            # still holds an unrelated bootstrap policy. That comparison
            # alone cannot certify the active policy as source-verified.
            if self._reloads > 0:
                self._record_confirmation_locked()

    def _src_name(self) -> str:
        path = getattr(self.source, "path", None)
        return path if isinstance(path, str) else self.source.__class__.__name__

    def _register_error(self, now: float, err: Exception, *, level: str, msg: str) -> None:
        """Log error/warning, advance backoff window with jitter, and set suppression."""
        with self._lock:
            self._last_error = err
            self._errors += 1
            self._consecutive_errors += 1
            is_invalid_data = isinstance(err, (ValueError, JSONSchemaValidationError)) or type(
                err
            ).__module__.startswith("yaml.")
            self._last_error_kind = (
                "invalid_policy"
                if is_invalid_data
                else "not_found"
                if isinstance(err, FileNotFoundError)
                else "source_error"
            )
            if is_invalid_data:
                if isinstance(self.guard, Guard):
                    self.guard.reject_policy(err)
            elif isinstance(self.guard, Guard):
                self.guard.mark_source_unavailable(err, deny=self.on_source_error == "deny")

            log_msg = msg
            log_args: tuple[object, ...] = ()
            if "%s" in msg:
                log_args = (self._src_name(),)

            if level == "warning":
                logger.warning(log_msg, *log_args)
            else:
                # Policy content may contain secrets; do not dump exception
                # values or chained validation errors into application logs.
                logger.error(log_msg, *log_args)

            self._backoff = min(self.backoff_max, max(self.backoff_min, self._backoff * 2.0))
            jitter = self._backoff * self.jitter_ratio * random.uniform(-1.0, 1.0)
            self._suppress_until = now + max(0.2, self._backoff + jitter)

    def _run_loop(self, base_interval: float) -> None:
        """Background loop: periodically call check_and_reload() until stopped."""
        while not self._stop_event.is_set():
            try:
                self.check_and_reload()
            except Exception as e:  # pragma: no cover
                logger.exception("RBACX: reloader loop error", exc_info=e)

            now = time.time()
            sleep_for = base_interval
            with self._lock:
                if now < self._suppress_until:
                    sleep_for = min(sleep_for, max(0.2, self._suppress_until - now))

            jitter = base_interval * self.jitter_ratio * random.uniform(-1.0, 1.0)
            sleep_for = max(0.2, sleep_for + jitter)

            end = time.time() + sleep_for
            while not self._stop_event.is_set():
                remaining = end - time.time()
                if remaining <= 0:
                    break
                self._stop_event.wait(timeout=min(0.5, remaining))


def load_policy(path: str) -> dict[str, Any]:
    """Convenience loader to satisfy tests that import a loader function."""
    return FilePolicySource(path).load()


__all__ = ["HotReloader", "ReloadDiagnostics", "FilePolicySource", "load_policy"]
