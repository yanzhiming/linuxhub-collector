"""Run orchestration: DB-driven task selection, locking, isolation, logging."""

from __future__ import annotations

import asyncio
import logging
import socket
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

from collector import __version__
from collector.config.loader import RuleLoader
from collector.config.schema import AppRule
from collector.db.repository import AppRecord, CollectorRepository
from collector.errors import DatabaseError
from collector.logging_setup import DatabaseLogHandler, bind_log_context
from collector.models import JobStatus, RunStatus
from collector.pipeline.core import CollectionPipeline
from collector.settings import Settings
from collector.util.ids import new_job_id, new_run_id

LOGGER = logging.getLogger("collector.runner")


@dataclass(slots=True)
class RunSummary:
    run_id: str
    mode: str
    total: int = 0
    succeeded: int = 0
    failed: int = 0
    skipped: int = 0
    needs_review: int = 0
    status: str = RunStatus.SUCCESS.value
    errors: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0


class CollectionRunner:
    def __init__(
        self,
        settings: Settings,
        repository: CollectorRepository,
        pipeline: CollectionPipeline,
        rule_loader: RuleLoader,
        *,
        log_handler: DatabaseLogHandler | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._settings = settings
        self._repository = repository
        self._pipeline = pipeline
        self._rules = rule_loader
        self._log_handler = log_handler
        self._logger = logger or LOGGER

    async def run(self, mode: str, *, app_ids: Sequence[str] | None = None) -> RunSummary:
        run_id = new_run_id()
        started = time.monotonic()
        summary = RunSummary(run_id=run_id, mode=mode)
        with bind_log_context(run_id=run_id):
            await self._safe_start_run(run_id, mode)
            try:
                ruleset = self._rules.load_all()
                records = await asyncio.to_thread(
                    self._repository.list_apps,
                    app_ids=app_ids,
                    due_only=(mode == "due"),
                    limit=self._settings.policy.due_batch_limit if mode == "due" else None,
                )
                summary.total = len(records)
                for record in records:
                    await self._run_one(record, ruleset, run_id, mode, summary)
                    await self._flush_logs()
            except Exception as exc:
                summary.errors.append(str(exc))
                summary.status = RunStatus.FAILED.value
                self._logger.exception("collection run aborted")
                raise
            finally:
                await self._flush_logs()
                summary.duration_seconds = round(time.monotonic() - started, 3)
                if summary.failed and (summary.succeeded or summary.skipped):
                    summary.status = RunStatus.PARTIAL.value
                elif summary.failed:
                    summary.status = RunStatus.FAILED.value
                elif summary.errors:
                    summary.status = RunStatus.FAILED.value
                else:
                    summary.status = RunStatus.SUCCESS.value
                await self._finish_run(run_id, summary)
        return summary

    async def _run_one(
        self,
        record: AppRecord,
        ruleset: object,
        run_id: str,
        mode: str,
        summary: RunSummary,
    ) -> None:
        rule: AppRule | None = None
        getter = getattr(ruleset, "get", None)
        if callable(getter):
            rule = getter(record.id)
        if rule is None:
            summary.failed += 1
            summary.errors.append(f"{record.id}: rule file missing")
            await self._record_missing_rule(record, run_id, mode)
            return

        claimed = await asyncio.to_thread(
            self._repository.claim_app,
            record.id,
            run_id,
            self._settings.policy.lock_lease_seconds,
        )
        if not claimed:
            summary.skipped += 1
            self._logger.info(
                "application is locked by another run; skipping",
                extra={"context": {"app_id": record.id}},
            )
            await self._flush_logs()
            return

        try:
            with bind_log_context(app_id=record.id):
                outcome = await self._pipeline.run_app(
                    rule, record, run_id=run_id, trigger=mode
                )
            if outcome.status is JobStatus.FAILED:
                summary.failed += 1
                summary.errors.append(
                    f"{record.id}: {outcome.error_message or outcome.error_code or 'failed'}"
                )
            elif outcome.status is JobStatus.NEEDS_REVIEW:
                summary.succeeded += 1
                summary.needs_review += 1
            else:
                summary.succeeded += 1
        except Exception as exc:
            summary.failed += 1
            summary.errors.append(f"{record.id}: {exc}")
            self._logger.exception(
                "application collection raised", extra={"context": {"app_id": record.id}}
            )
        finally:
            try:
                await asyncio.to_thread(self._repository.release_app, record.id, run_id)
            except Exception:
                self._logger.exception(
                    "failed to release application lock",
                    extra={"context": {"app_id": record.id}},
                )

    async def _record_missing_rule(self, record: AppRecord, run_id: str, mode: str) -> None:
        job_id = new_job_id()
        try:
            await asyncio.to_thread(
                self._repository.start_job, job_id, run_id, record.id, mode
            )
            await asyncio.to_thread(
                self._repository.finish_job,
                job_id,
                status=JobStatus.FAILED.value,
                error_code="rule_missing",
                error_message=f"no YAML rule found for {record.id}",
                duration_ms=0,
            )
        except DatabaseError:
            self._logger.exception(
                "cannot record missing-rule job", extra={"context": {"app_id": record.id}}
            )

    async def _safe_start_run(self, run_id: str, mode: str) -> None:
        try:
            await asyncio.to_thread(
                self._repository.start_run,
                run_id,
                mode,
                socket.gethostname(),
                __version__,
            )
        except DatabaseError:
            self._logger.exception("cannot create run row")

    async def _finish_run(self, run_id: str, summary: RunSummary) -> None:
        try:
            await asyncio.to_thread(
                self._repository.finish_run,
                run_id,
                status=summary.status,
                apps_total=summary.total,
                apps_succeeded=summary.succeeded,
                apps_failed=summary.failed,
                apps_skipped=summary.skipped,
                error_summary="; ".join(summary.errors[:20]) or None,
            )
        except DatabaseError:
            self._logger.exception("cannot finish run row")

    async def _flush_logs(self) -> None:
        if self._log_handler is None:
            return
        entries = self._log_handler.drain(500)
        if not entries:
            return
        try:
            await asyncio.to_thread(self._repository.insert_logs, entries)
        except Exception as exc:
            # Never let logging failures break collection; write to stderr directly.
            print(f"warning: failed to persist {len(entries)} log rows: {exc}", file=sys.stderr)
