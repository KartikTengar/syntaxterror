"""Tests for logging configuration.

Regression: a JsonFormatter whose `fmt` referenced the *renamed* fields raised
KeyError('levelname') on every stdlib log record (e.g. SQLAlchemy's ROLLBACK).
logging swallows formatter errors, so the API stayed up while flooding stderr —
silent breakage that only the compose log scan caught.
"""

import io
import json
import logging

import pytest
from droidtrace.core.logging import setup_logging


@pytest.fixture
def json_logs(monkeypatch: pytest.MonkeyPatch) -> io.StringIO:
    """Run setup_logging() with JSON output captured from stdout."""
    monkeypatch.setenv("LOG_FORMAT", "json")
    monkeypatch.setenv("LOG_LEVEL", "INFO")
    stream = io.StringIO()
    monkeypatch.setattr("sys.stdout", stream)
    setup_logging()
    return stream


def _emitted_lines(stream: io.StringIO) -> list[str]:
    return [line for line in stream.getvalue().splitlines() if line.strip()]


def test_stdlib_records_emit_json_with_renamed_fields(json_logs: io.StringIO) -> None:
    logging.getLogger("some_thirdparty.engine").info("ROLLBACK")

    lines = _emitted_lines(json_logs)
    assert len(lines) == 1, f"expected exactly one log line, got: {lines}"

    record = json.loads(lines[0])
    assert record["message"] == "ROLLBACK"
    assert record["level"] == "INFO"
    assert record["name"] == "some_thirdparty.engine"
    assert "timestamp" in record
    # Renamed fields must not also appear under their stdlib names.
    assert "levelname" not in record
    assert "asctime" not in record


def test_noisy_library_info_records_are_suppressed(json_logs: io.StringIO) -> None:
    """setup_logging() raises sqlalchemy.engine to WARNING to cut log volume."""
    logging.getLogger("sqlalchemy.engine").info("SELECT 1")

    assert _emitted_lines(json_logs) == []

    logging.getLogger("sqlalchemy.engine").warning("connection_invalidated")

    assert len(_emitted_lines(json_logs)) == 1


def test_extra_fields_from_callers_are_preserved(json_logs: io.StringIO) -> None:
    logging.getLogger("droidtrace.test").info("job_finished", extra={"job_id": "abc123"})

    record = json.loads(_emitted_lines(json_logs)[0])

    assert record["job_id"] == "abc123"
    assert record["level"] == "INFO"


def test_formatter_does_not_raise_on_warnings(json_logs: io.StringIO) -> None:
    """Formatter errors are swallowed by logging; assert real output is produced."""
    logging.getLogger("droidtrace.test").warning("engine_timeout", extra={"engine": "androguard"})

    record = json.loads(_emitted_lines(json_logs)[0])

    assert record["level"] == "WARNING"
    assert record["engine"] == "androguard"


def test_redaction_masks_credentials_and_dsn_userinfo() -> None:
    from droidtrace.core.logging import redact_event

    event = redact_event(
        None,
        "warning",
        {
            "event": "upstream_failed",
            "error": (
                "postgresql://droidtrace:hunter2@postgres/db failed; "
                "Authorization: Bearer abc.def.ghi; token=plain-secret"
            ),
            "api_key": "key-value",
            "nested": {"password": "nested-secret", "safe": "kept"},
        },
    )

    assert event["api_key"] == "[REDACTED]"
    assert event["nested"]["password"] == "[REDACTED]"
    assert event["nested"]["safe"] == "kept"
    rendered = str(event["error"])
    assert "hunter2" not in rendered
    assert "abc.def.ghi" not in rendered
    assert "plain-secret" not in rendered
    assert "upstream_failed" == event["event"]
