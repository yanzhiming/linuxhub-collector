"""Cleanup of temporary files and orphaned COS objects."""

from __future__ import annotations

import asyncio
import logging
import shutil
import time
from dataclasses import dataclass, field

from collector.db.repository import CollectorRepository
from collector.settings import Settings
from collector.storage.cos import CosStorage

LOGGER = logging.getLogger("collector.cleanup")


@dataclass(slots=True)
class CleanupReport:
    temp_dirs_removed: int = 0
    staging_scanned: int = 0
    objects_deleted: int = 0
    objects_missing: int = 0
    rows_committed: int = 0
    rows_orphaned: int = 0
    errors: list[str] = field(default_factory=list)
    dry_run: bool = False


class CleanupService:
    def __init__(
        self,
        settings: Settings,
        repository: CollectorRepository,
        storage: CosStorage,
    ) -> None:
        self._settings = settings
        self._repository = repository
        self._storage = storage

    async def run(self, *, dry_run: bool = False) -> CleanupReport:
        report = CleanupReport(dry_run=dry_run)
        self._cleanup_temp(report, dry_run=dry_run)
        await self._cleanup_staging(report, dry_run=dry_run)
        LOGGER.info(
            "cleanup finished",
            extra={
                "context": {
                    "temp_dirs_removed": report.temp_dirs_removed,
                    "staging_scanned": report.staging_scanned,
                    "objects_deleted": report.objects_deleted,
                    "rows_orphaned": report.rows_orphaned,
                    "dry_run": dry_run,
                }
            },
        )
        return report

    def _cleanup_temp(self, report: CleanupReport, *, dry_run: bool) -> None:
        root = self._settings.work_dir / "runs"
        if not root.is_dir():
            return
        cutoff = time.time() - self._settings.policy.temp_cleanup_hours * 3600
        for entry in root.iterdir():
            if not entry.is_dir():
                continue
            try:
                if entry.stat().st_mtime >= cutoff:
                    continue
            except OSError:
                continue
            report.temp_dirs_removed += 1
            if not dry_run:
                shutil.rmtree(entry, ignore_errors=True)

    async def _cleanup_staging(self, report: CleanupReport, *, dry_run: bool) -> None:
        try:
            rows = await asyncio.to_thread(
                self._repository.stale_staging,
                ttl_hours=self._settings.policy.staging_ttl_hours,
            )
        except Exception as exc:
            report.errors.append(f"cannot list stale staging rows: {exc}")
            return
        for row in rows:
            report.staging_scanned += 1
            try:
                if await asyncio.to_thread(
                    self._repository.object_key_is_published, row.object_key
                ):
                    report.rows_committed += 1
                    if not dry_run:
                        await asyncio.to_thread(
                            self._repository.mark_staging, row.staging_id, "committed"
                        )
                    continue

                if not self._storage.enabled:
                    report.errors.append(
                        f"staging {row.staging_id} left untouched: COS disabled"
                    )
                    continue

                head = await self._storage.head_object(row.object_key)
                if head is None:
                    report.objects_missing += 1
                    report.rows_orphaned += 1
                    if not dry_run:
                        await asyncio.to_thread(
                            self._repository.mark_staging,
                            row.staging_id,
                            "orphaned",
                            "object does not exist in COS",
                        )
                    continue

                object_matches = (
                    head.size == row.size and head.metadata.get("sha256") == row.sha256
                )
                if not object_matches:
                    self._logger_warning(
                        "staging object metadata does not match; removing unreferenced object",
                        row.object_key,
                    )
                report.objects_deleted += 1
                report.rows_orphaned += 1
                if not dry_run:
                    await self._storage.delete_object(row.object_key)
                    await asyncio.to_thread(
                        self._repository.mark_staging,
                        row.staging_id,
                        "orphaned",
                        "unreferenced upload removed by cleanup",
                    )
            except Exception as exc:
                report.errors.append(f"staging {row.staging_id}: {exc}")

    @staticmethod
    def _logger_warning(message: str, key: str) -> None:
        LOGGER.warning(message, extra={"context": {"object_key": key}})
