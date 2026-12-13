"""Structured logging: JSON console output, context binding and a MySQL sink."""

from __future__ import annotations

import json
import logging
import sys
import traceback
from collections import deque
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any, TextIO

from collector.settings import Settings
from collector.util.redact import Redactor

run_id_var: ContextVar[str | None] = ContextVar("run_id", default=None)
job_id_var: ContextVar[str | None] = ContextVar("job_id", default=None)
app_id_var: ContextVar[str | None] = ContextVar("app_id", default=None)
stage_var: ContextVar[str | None] = ContextVar("stage", default=None)

_CONTEXT_ATTRS = ("run_id", "job_id", "app_id", "stage")
_DB_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


@contextmanager
def bind_log_context(
    *,
    run_id: str | None = None,
    job_id: str | None = None,
    app_id: str | None = None,
    stage: str | None = None,
) -> Iterator[None]:
    tokens = []
    if run_id is not None:
        tokens.append((run_id_var, run_id_var.set(run_id)))
    if job_id is not None:
        tokens.append((job_id_var, job_id_var.set(job_id)))
    if app_id is not None:
        tokens.append((app_id_var, app_id_var.set(app_id)))
    if stage is not None:
        tokens.append((stage_var, stage_var.set(stage)))
    try:
        yield
    finally:
        for variable, token in reversed(tokens):
            variable.reset(token)


@contextmanager
def stage(name: str) -> Iterator[None]:
    token = stage_var.set(name)
    try:
        yield
    finally:
        stage_var.reset(token)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)


def _safe_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _safe_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_safe_json(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _context() -> dict[str, str | None]:
    return {name: globals()[f"{name}_var"].get() for name in _CONTEXT_ATTRS}


def _exception_text(record: logging.LogRecord) -> str | None:
    if not record.exc_info:
        return None
    exception = record.exc_info[1]
    if exception is None:
        return None
    return "".join(traceback.format_exception(*record.exc_info))


def build_payload(record: logging.LogRecord, redactor: Redactor) -> dict[str, Any]:
    try:
        message = record.getMessage()
    except Exception:  # pragma: no cover - defensive against malformed formats
        message = str(record.msg)
    context = _safe_json(getattr(record, "context", None)) or {}
    payload: dict[str, Any] = {
        "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        "level": record.levelname,
        "logger": record.name,
        "message": redactor.redact_text(message),
        **_context(),
    }
    if context:
        payload["context"] = redactor.redact_mapping(context)
    exception_text = _exception_text(record)
    if exception_text:
        payload["exception"] = redactor.redact_text(exception_text)
    return payload


class JsonFormatter(logging.Formatter):
    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(build_payload(record, self._redactor), ensure_ascii=False, separators=(",", ":"))


class ConsoleFormatter(logging.Formatter):
    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        payload = build_payload(record, self._redactor)
        prefix = payload["ts"][11:23]
        parts = [prefix, f"{payload['level']:<8}"]
        if payload.get("app_id"):
            parts.append(str(payload["app_id"]))
        if payload.get("stage"):
            parts.append(f"[{payload['stage']}]")
        parts.append(str(payload["message"]))
        line = " ".join(parts)
        if payload.get("exception"):
            line = f"{line}\n{payload['exception']}"
        return line


class DatabaseLogHandler(logging.Handler):
    """Buffers structured records for batch insertion into ``collector_logs``."""

    def __init__(self, redactor: Redactor, max_buffer: int = 20000) -> None:
        super().__init__(level=logging.INFO)
        self._redactor = redactor
        self._buffer: deque[dict[str, Any]] = deque(maxlen=max_buffer)
        self.dropped = 0

    def emit(self, record: logging.LogRecord) -> None:
        if record.levelname not in _DB_LEVELS:
            return
        if len(self._buffer) == self._buffer.maxlen:
            self.dropped += 1
        payload = build_payload(record, self._redactor)
        self._buffer.append(
            {
                "ts": datetime.now(UTC),
                "run_id": payload.get("run_id"),
                "job_id": payload.get("job_id"),
                "app_id": payload.get("app_id"),
                "level": payload["level"],
                "stage": payload.get("stage"),
                "message": payload["message"],
                "context": {k: v for k, v in payload.items() if k not in {"ts", "level", "message", "logger", "run_id", "job_id", "app_id", "stage"}},
            }
        )

    def drain(self, limit: int = 1000) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        while self._buffer and len(entries) < limit:
            entries.append(self._buffer.popleft())
        return entries

    @property
    def pending(self) -> int:
        return len(self._buffer)


def configure_logging(
    settings: Settings,
    stream: TextIO | None = None,
    *,
    redactor: Redactor | None = None,
    enable_database: bool = True,
) -> DatabaseLogHandler | None:
    redactor = redactor or Redactor(settings.secret_values())
    handler = logging.StreamHandler(stream or sys.stdout)
    handler.setFormatter(
        JsonFormatter(redactor) if settings.log_format == "json" else ConsoleFormatter(redactor)
    )
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(settings.log_level)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("asyncio").setLevel(logging.WARNING)
    logging.getLogger("playwright").setLevel(logging.WARNING)

    if not enable_database:
        return None
    db_handler = DatabaseLogHandler(redactor)
    root.addHandler(db_handler)
    return db_handler
