import rbacx.logging.decision_logger as dlmod


# Logging errors must not expose arbitrary exception text (including credentials).
def test_decision_logger_calls_debug_on_redaction_error(monkeypatch):
    # Force sampling to pass
    monkeypatch.setattr(dlmod.random, "random", lambda: 0.0, raising=True)

    # Make apply_obligations raise to enter the except branch
    def boom(*args, **kwargs):
        raise RuntimeError("redaction failed")

    monkeypatch.setattr(dlmod, "apply_obligations", boom, raising=True)

    # Stub logger capturing debug() calls and accepting log()
    class StubLogger:
        def __init__(self):
            self.debug_calls = []
            self.logged = []

        # We need a callable 'debug' for the branch to execute
        def debug(self, msg, **kwargs):
            self.debug_calls.append((msg, kwargs))

        def log(self, level, msg):
            self.logged.append((level, msg))

    logger = StubLogger()
    dlog = dlmod.DecisionLogger(
        sample_rate=1.0,
        redactions=[{"type": "mask_fields", "fields": ["user.email"]}],
        as_json=True,
    )
    # Inject our stub logger so callable(dbg) is True
    dlog.logger = logger

    # Run
    dlog.log({"env": {"user": {"email": "a@b"}}})

    # Assert a generic diagnostic was emitted without the exception traceback.
    assert logger.debug_calls, "debug() was not called"
    msg, kwargs = logger.debug_calls[0]
    assert msg == "DecisionLogger: failed to apply redactions"
    assert kwargs.get("exc_info") is not True
    assert "a@b" not in logger.logged[-1][1]
    assert "_redaction_failed" in logger.logged[-1][1]

    # And the normal emit still happened
    assert logger.logged, "logger.log() was not called"
