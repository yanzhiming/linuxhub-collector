"""Structured logging: JSON output, context binding, redaction, DB buffering."""

from __future__ import annotations

import io
import json
import logging

from collector.logging_setup import (
    DatabaseLogHandler,
    JsonFormatter,
    bind_log_context,
    build_payload,
    configure_logging,
)
from collector.util.redact import Redactor
from tests.support import build_settings


def _record(message: str, *, context: dict | None = None, level: int = logging.INFO) -> logging.LogRecord:
    record = logging.LogRecord("collector.test", level, __file__, 1, message, None, None)
    if context is not None:
        record.context = context  # type: ignore[attr-defined]
    return record


def test_build_payload_adds_context_and_redacts() -> None:
    redactor = Redactor(["super-secret-token"])
    with bind_log_context(run_id="run-1", job_id="job-1", app_id="sample-app", stage="download"):
        record = _record(
            "downloading super-secret-token",
            context={"password": "hunter2", "url": "https://example.com?token=abc"},
        )
        payload = build_payload(record, redactor)
    assert payload["run_id"] == "run-1"
    assert payload["job_id"] == "job-1"
    assert payload["app_id"] == "sample-app"
    assert payload["stage"] == "download"
    assert "super-secret-token" not in payload["message"]
    assert payload["context"]["password"] == "***"
    assert "token=abc" not in payload["context"]["url"]


def test_json_formatter_emits_one_object() -> None:
    redactor = Redactor(["abc-secret"])
    formatter = JsonFormatter(redactor)
    with bind_log_context(run_id="run-2"):
        line = formatter.format(_record("token abc-secret", context={"token": "abc-secret"}))
    payload = json.loads(line)
    assert payload["level"] == "INFO"
    assert payload["run_id"] == "run-2"
    assert "abc-secret" not in line


def test_configure_logging_writes_json_and_buffers_db_rows() -> None:
    settings = build_settings().model_copy(update={"log_format": "json", "log_level": "INFO"})
    stream = io.StringIO()
    handler = configure_logging(
        settings, stream=stream, redactor=Redactor(["top-secret"]), enable_database=True
    )
    assert isinstance(handler, DatabaseLogHandler)
    logger = logging.getLogger("collector.test.configure")
    with bind_log_context(run_id="run-3", app_id="sample-app"):
        logger.info("publishing", extra={"context": {"password": "top-secret"}})
    payload = json.loads(stream.getvalue().strip().splitlines()[-1])
    assert payload["run_id"] == "run-3"
    assert payload["context"]["password"] == "***"

    entries = handler.drain()
    assert entries
    entry = entries[-1]
    assert entry["run_id"] == "run-3"
    assert entry["app_id"] == "sample-app"
    assert entry["message"] == "publishing"


def test_database_log_handler_redacts_and_drains() -> None:
    handler = DatabaseLogHandler(Redactor(["another-secret"]))
    logger = logging.getLogger("collector.test.dbhandler")
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        with bind_log_context(run_id="run-4", job_id="job-4"):
            logger.warning("found another-secret", extra={"context": {"api_key": "another-secret"}})
        entries = handler.drain(10)
    finally:
        logger.removeHandler(handler)
    assert handler.pending == 0
    assert entries[0]["level"] == "WARNING"
    assert entries[0]["run_id"] == "run-4"
    assert entries[0]["job_id"] == "job-4"
    assert "another-secret" not in json.dumps(entries[0], ensure_ascii=False, default=str)
