"""Regression tests: configured redactions must never fail open (S16/S19)."""

import json
import logging

import pytest

import rbacx.logging.decision_logger as logger_module
from rbacx.logging.decision_logger import DecisionLogger


class MemoryHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


@pytest.fixture
def memory_log():
    logger = logging.getLogger("rbacx.audit.s16")
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    handler = MemoryHandler()
    logger.addHandler(handler)
    yield logger, handler
    logger.removeHandler(handler)


@pytest.mark.parametrize("path", ["items[-1].token", "items[2000000].token", "items[bad].token"])
@pytest.mark.parametrize("as_json", [True, False])
def test_bad_redaction_path_drops_entire_env(memory_log, path, as_json):
    logger, sink = memory_log
    DecisionLogger(
        logger_name=logger.name,
        redactions=[{"type": "redact_fields", "fields": [path]}],
        as_json=as_json,
    ).log({"env": {"items": [{"token": "sensitive123"}]}, "decision": "deny"})
    assert len(sink.messages) >= 1
    assert all("sensitive123" not in message for message in sink.messages)
    assert "_redaction_failed" in sink.messages[-1]
    if as_json:
        assert json.loads(sink.messages[-1])["env"] == {"_redaction_failed": True}


@pytest.mark.parametrize(
    "spec",
    [
        {"type": "unknown", "fields": ["token"]},
        {"type": "redact_fields", "fields": "token"},
        {"type": "redact_fields"},
    ],
)
def test_invalid_redaction_specs_drop_env(memory_log, spec):
    logger, sink = memory_log
    DecisionLogger(logger_name=logger.name, redactions=[spec], as_json=True).log(
        {"env": {"token": "sensitive123"}, "decision": "permit"}
    )
    assert json.loads(sink.messages[-1])["env"] == {"_redaction_failed": True}
    assert all("sensitive123" not in message for message in sink.messages)


def test_exception_text_containing_secret_not_logged_in_traceback(memory_log, monkeypatch):
    logger, sink = memory_log

    def boom(*args, **kwargs):
        raise ValueError("a leaked value: sensitive123")

    monkeypatch.setattr(logger_module, "apply_obligations", boom)
    DecisionLogger(
        logger_name=logger.name,
        redactions=[{"type": "redact_fields", "fields": ["token"]}],
        as_json=True,
    ).log({"env": {"token": "sensitive123"}, "decision": "permit"})
    assert all("sensitive123" not in message for message in sink.messages)
    assert json.loads(sink.messages[-1])["env"] == {"_redaction_failed": True}


def test_partial_in_place_failure_never_logs_env(memory_log, monkeypatch):
    logger, sink = memory_log

    def partially_masked(env, redactions, **kwargs):
        env["token"] = "[REDACTED]"
        raise RuntimeError("could not redact sensitive123")

    monkeypatch.setattr(logger_module, "apply_obligations", partially_masked)
    DecisionLogger(
        logger_name=logger.name,
        redactions=[{"type": "redact_fields", "fields": ["token"]}],
        as_json=True,
        redact_in_place=True,
    ).log({"env": {"token": "sensitive123", "password": "hidden-secret"}})
    assert all(
        "hidden-secret" not in message and "sensitive123" not in message
        for message in sink.messages
    )
    assert json.loads(sink.messages[-1])["env"] == {"_redaction_failed": True}


def test_size_serialization_failure_drops_env(memory_log, monkeypatch):
    logger, sink = memory_log

    def boom(*args, **kwargs):
        raise ValueError("could not serialize sensitive123")

    monkeypatch.setattr(logger_module.json, "dumps", boom)
    DecisionLogger(logger_name=logger.name, max_env_bytes=20, as_json=False).log(
        {"env": {"token": "sensitive123"}, "decision": "permit"}
    )
    assert "_serialization_failed" in sink.messages[-1]
    assert all("sensitive123" not in message for message in sink.messages)


@pytest.mark.parametrize("invalid_env", ["not-a-dictionary", 123])
def test_invalid_env_cannot_bypass_redaction(memory_log, invalid_env):
    logger, sink = memory_log
    DecisionLogger(
        logger_name=logger.name,
        redactions=[{"type": "redact_fields", "fields": ["token"]}],
        as_json=True,
    ).log({"env": invalid_env, "decision": "permit"})
    assert json.loads(sink.messages[-1])["env"] == {"_redaction_failed": True}
    assert all("not-a-dictionary" not in message for message in sink.messages)
