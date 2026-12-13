"""MySQL repository: runs, jobs, locks, idempotent publishing, reviews, logs."""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import inspect, insert, or_, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

from collector.db.schema import (
    REQUIRED_TABLES,
    app_collect_state,
    apps,
    collect_jobs,
    collector_logs,
    collector_runs,
    package_releases,
    release_audit,
    review_tasks,
    upload_staging,
)
from collector.errors import DatabaseError, ReleaseConflict
from collector.models import DistributionMode, PackageFormat, TargetArch
from collector.util.time import to_mysql, utcnow

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AppRecord:
    id: str
    name: str
    rule_path: str
    check_interval_seconds: int
    enabled: bool
    next_check_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class StoredRelease:
    release_id: int
    app_id: str
    version: str
    package_version: str
    package_name: str
    package_format: PackageFormat
    arch: TargetArch
    sha256: str
    filename: str
    size: int
    distribution: DistributionMode
    object_key: str | None
    object_url: str | None
    upstream_url: str
    source_name: str | None
    published_at: datetime | None
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PublishInput:
    version: str
    package_version: str
    package_name: str
    version_scheme: str
    package_format: PackageFormat
    arch: TargetArch
    filename: str
    size: int
    sha256: str
    distribution: DistributionMode
    object_key: str | None
    object_url: str | None
    upstream_url: str
    source_name: str | None
    metadata: Mapping[str, Any]
    staging_id: str | None = None


@dataclass(frozen=True, slots=True)
class StagingRecord:
    staging_id: str
    job_id: str
    app_id: str
    object_key: str
    sha256: str
    size: int
    state: str
    created_at: datetime


def _row_to_release(row: Mapping[str, Any]) -> StoredRelease:
    return StoredRelease(
        release_id=int(row["id"]),
        app_id=str(row["app_id"]),
        version=str(row["version"]),
        package_version=str(row["package_version"]),
        package_name=str(row["package_name"]),
        package_format=PackageFormat(row["format"]),
        arch=TargetArch(row["arch"]),
        sha256=str(row["sha256"]),
        filename=str(row["filename"]),
        size=int(row["size_bytes"] or 0),
        distribution=DistributionMode(row["distribution"]),
        object_key=row["object_key"],
        object_url=row["object_url"],
        upstream_url=str(row["upstream_url"]),
        source_name=row["source_name"],
        published_at=row["published_at"],
        metadata=row["artifact_metadata"] or {},
    )


def _row_to_staging(row: Mapping[str, Any]) -> StagingRecord:
    return StagingRecord(
        staging_id=str(row["staging_id"]),
        job_id=str(row["job_id"]),
        app_id=str(row["app_id"]),
        object_key=str(row["object_key"]),
        sha256=str(row["sha256"]),
        size=int(row["size_bytes"] or 0),
        state=str(row["state"]),
        created_at=row["created_at"],
    )


def _is_deadlock(exc: OperationalError) -> bool:
    args = getattr(exc.orig, "args", ())
    code = args[0] if args else None
    return code in {1205, 1213}


class CollectorRepository:
    def __init__(self, engine: Engine, *, logger: logging.Logger | None = None) -> None:
        self._engine = engine
        self._logger = logger or LOGGER

    @property
    def engine(self) -> Engine:
        return self._engine

    def _now(self) -> datetime:
        return to_mysql(utcnow())  # type: ignore[return-value]

    # ------------------------------------------------------------------
    # Health / schema contract
    # ------------------------------------------------------------------

    def ping(self) -> None:
        try:
            with self._engine.connect() as connection:
                connection.execute(select(1))
        except SQLAlchemyError as exc:
            raise DatabaseError(f"MySQL connection failed: {exc}") from exc

    def schema_issues(self) -> list[str]:
        issues: list[str] = []
        inspector = inspect(self._engine)
        existing_tables = set(inspector.get_table_names())
        for table in REQUIRED_TABLES:
            if table.name not in existing_tables:
                issues.append(f"missing table `{table.name}`")
                continue
            existing_columns = {column["name"] for column in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name not in existing_columns:
                    issues.append(f"missing column `{table.name}.{column.name}`")
        return issues

    # ------------------------------------------------------------------
    # Runs and jobs
    # ------------------------------------------------------------------

    def start_run(self, run_id: str, mode: str, hostname: str, collector_version: str) -> None:
        now = self._now()
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    insert(collector_runs).values(
                        run_id=run_id,
                        mode=mode,
                        status="running",
                        hostname=hostname[:255],
                        collector_version=collector_version[:32],
                        started_at=now,
                        created_at=now,
                    )
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot create collector run: {exc}") from exc

    def finish_run(
        self,
        run_id: str,
        *,
        status: str,
        apps_total: int,
        apps_succeeded: int,
        apps_failed: int,
        apps_skipped: int,
        error_summary: str | None = None,
    ) -> None:
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    update(collector_runs)
                    .where(collector_runs.c.run_id == run_id)
                    .values(
                        status=status,
                        finished_at=self._now(),
                        apps_total=apps_total,
                        apps_succeeded=apps_succeeded,
                        apps_failed=apps_failed,
                        apps_skipped=apps_skipped,
                        error_summary=(error_summary or "")[:60000] or None,
                    )
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot finish collector run: {exc}") from exc

    def start_job(self, job_id: str, run_id: str, app_id: str, trigger: str) -> None:
        now = self._now()
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    insert(collect_jobs).values(
                        job_id=job_id,
                        run_id=run_id,
                        app_id=app_id,
                        trigger=trigger,
                        status="running",
                        started_at=now,
                        created_at=now,
                    )
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot create collect job: {exc}") from exc

    def finish_job(
        self,
        job_id: str,
        *,
        status: str,
        source_name: str | None = None,
        detected_version: str | None = None,
        published_count: int = 0,
        review_count: int = 0,
        attempts: int = 0,
        error_code: str | None = None,
        error_message: str | None = None,
        duration_ms: int | None = None,
        result: Mapping[str, Any] | None = None,
    ) -> None:
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    update(collect_jobs)
                    .where(collect_jobs.c.job_id == job_id)
                    .values(
                        status=status,
                        source_name=source_name,
                        detected_version=detected_version,
                        published_count=published_count,
                        review_count=review_count,
                        attempts=attempts,
                        error_code=error_code,
                        error_message=(error_message or "")[:60000] or None,
                        duration_ms=duration_ms,
                        result=dict(result) if result is not None else None,
                        finished_at=self._now(),
                    )
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot finish collect job: {exc}") from exc

    # ------------------------------------------------------------------
    # Applications and locking
    # ------------------------------------------------------------------

    def list_apps(
        self,
        *,
        app_ids: Sequence[str] | None = None,
        due_only: bool = False,
        limit: int | None = None,
        now: datetime | None = None,
    ) -> list[AppRecord]:
        condition = apps.c.enabled.is_(True)
        if app_ids:
            condition = condition & apps.c.id.in_(list(app_ids))
        if due_only:
            current = to_mysql(now or utcnow())
            condition = condition & or_(
                app_collect_state.c.next_check_at.is_(None),
                app_collect_state.c.next_check_at <= current,
            )
        statement = (
            select(
                apps.c.id,
                apps.c.name,
                apps.c.rule_path,
                apps.c.check_interval_seconds,
                apps.c.enabled,
                app_collect_state.c.next_check_at,
            )
            .select_from(apps.outerjoin(app_collect_state, apps.c.id == app_collect_state.c.app_id))
            .where(condition)
            .order_by(app_collect_state.c.next_check_at.is_(None).desc(), app_collect_state.c.next_check_at.asc())
        )
        if limit:
            statement = statement.limit(limit)
        try:
            with self._engine.connect() as connection:
                rows = connection.execute(statement).mappings().all()
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot list applications: {exc}") from exc
        return [
            AppRecord(
                id=str(row["id"]),
                name=str(row["name"]),
                rule_path=str(row["rule_path"]),
                check_interval_seconds=int(row["check_interval_seconds"]),
                enabled=bool(row["enabled"]),
                next_check_at=row["next_check_at"],
            )
            for row in rows
        ]

    def ensure_state(self, app_id: str) -> None:
        now = self._now()
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    insert(app_collect_state).values(
                        app_id=app_id,
                        consecutive_failures=0,
                        updated_at=now,
                    )
                )
        except IntegrityError:
            return
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot initialise collect state for {app_id}: {exc}") from exc

    def claim_app(self, app_id: str, run_id: str, lease_seconds: int) -> bool:
        self.ensure_state(app_id)
        now = self._now()
        lease_until = now + timedelta(seconds=lease_seconds)
        try:
            with self._engine.begin() as connection:
                row = connection.execute(
                    select(app_collect_state.c.app_id)
                    .where(
                        app_collect_state.c.app_id == app_id,
                        or_(
                            app_collect_state.c.locked_until.is_(None),
                            app_collect_state.c.locked_until < now,
                        ),
                    )
                    .with_for_update(skip_locked=True)
                ).first()
                if row is None:
                    return False
                connection.execute(
                    update(app_collect_state)
                    .where(app_collect_state.c.app_id == app_id)
                    .values(locked_by=run_id, locked_until=lease_until, updated_at=now)
                )
                return True
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot lock application {app_id}: {exc}") from exc

    def release_app(self, app_id: str, run_id: str | None = None) -> None:
        condition = app_collect_state.c.app_id == app_id
        if run_id:
            condition = condition & or_(
                app_collect_state.c.locked_by.is_(None),
                app_collect_state.c.locked_by == run_id,
            )
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    update(app_collect_state)
                    .where(condition)
                    .values(locked_by=None, locked_until=None, updated_at=self._now())
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot release application lock: {exc}") from exc

    def record_success(
        self,
        app_id: str,
        *,
        next_check_at: datetime,
        published_version: str | None = None,
    ) -> None:
        now = self._now()
        values: dict[str, Any] = {
            "last_checked_at": now,
            "last_success_at": now,
            "next_check_at": to_mysql(next_check_at),
            "consecutive_failures": 0,
            "locked_by": None,
            "locked_until": None,
            "updated_at": now,
        }
        if published_version:
            values["last_published_version"] = published_version
        self._update_state(app_id, values, "record success")

    def record_failure(self, app_id: str, *, next_check_at: datetime) -> None:
        now = self._now()
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    update(app_collect_state)
                    .where(app_collect_state.c.app_id == app_id)
                    .values(
                        last_checked_at=now,
                        next_check_at=to_mysql(next_check_at),
                        consecutive_failures=app_collect_state.c.consecutive_failures + 1,
                        locked_by=None,
                        locked_until=None,
                        updated_at=now,
                    )
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot record failure for {app_id}: {exc}") from exc

    def _update_state(self, app_id: str, values: dict[str, Any], action: str) -> None:
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    update(app_collect_state)
                    .where(app_collect_state.c.app_id == app_id)
                    .values(**values)
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot {action} for {app_id}: {exc}") from exc

    # ------------------------------------------------------------------
    # Published releases
    # ------------------------------------------------------------------

    def published_releases(self, app_id: str) -> list[StoredRelease]:
        statement = (
            select(package_releases)
            .where(
                package_releases.c.app_id == app_id,
                package_releases.c.status == "published",
            )
            .order_by(package_releases.c.published_at.desc())
        )
        try:
            with self._engine.connect() as connection:
                rows = connection.execute(statement).mappings().all()
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot read released packages for {app_id}: {exc}") from exc
        return [_row_to_release(row) for row in rows]

    def find_release_by_sha(self, app_id: str, sha256: str) -> StoredRelease | None:
        statement = select(package_releases).where(
            package_releases.c.app_id == app_id,
            package_releases.c.sha256 == sha256,
            package_releases.c.status == "published",
        )
        try:
            with self._engine.connect() as connection:
                row = connection.execute(statement).mappings().first()
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot look up release by hash: {exc}") from exc
        return _row_to_release(row) if row else None

    def object_key_is_published(self, object_key: str) -> bool:
        statement = select(package_releases.c.id).where(
            package_releases.c.object_key == object_key,
            package_releases.c.status == "published",
        )
        try:
            with self._engine.connect() as connection:
                return connection.execute(statement).first() is not None
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot check published object {object_key}: {exc}") from exc

    def publish(
        self,
        *,
        job_id: str,
        app_id: str,
        releases: Sequence[PublishInput],
        actor: str,
        next_check_at: datetime,
        last_version: str | None = None,
    ) -> list[int]:
        """Insert releases, audit rows, commit staging and clear the lock atomically."""
        if not releases:
            return []
        now = self._now()
        ids: list[int] = []
        for attempt in range(3):
            ids = []
            try:
                with self._engine.begin() as connection:
                    for item in releases:
                        existing = connection.execute(
                            select(
                                package_releases.c.id,
                                package_releases.c.sha256,
                                package_releases.c.status,
                            )
                            .where(
                                package_releases.c.app_id == app_id,
                                package_releases.c.format == item.package_format.value,
                                package_releases.c.arch == item.arch.value,
                                package_releases.c.version == item.version,
                            )
                            .with_for_update()
                        ).mappings().first()
                        if existing is not None:
                            if str(existing["sha256"]).lower() != item.sha256.lower():
                                raise ReleaseConflict(
                                    f"version {item.version} ({item.package_format}/{item.arch}) already "
                                    "exists with a different SHA256",
                                    existing_sha256=str(existing["sha256"]),
                                    new_sha256=item.sha256,
                                )
                            ids.append(int(existing["id"]))
                            continue

                        result = connection.execute(
                            insert(package_releases).values(
                                app_id=app_id,
                                version=item.version,
                                package_version=item.package_version,
                                package_name=item.package_name,
                                version_scheme=item.version_scheme,
                                format=item.package_format.value,
                                arch=item.arch.value,
                                filename=item.filename,
                                size_bytes=item.size,
                                sha256=item.sha256,
                                distribution=item.distribution.value,
                                object_key=item.object_key,
                                object_url=item.object_url,
                                upstream_url=item.upstream_url,
                                source_name=item.source_name,
                                artifact_metadata=dict(item.metadata),
                                status="published",
                                published_at=now,
                                created_at=now,
                                updated_at=now,
                            )
                        )
                        release_id = int(result.inserted_primary_key[0])
                        ids.append(release_id)
                        connection.execute(
                            insert(release_audit).values(
                                app_id=app_id,
                                release_id=release_id,
                                job_id=job_id,
                                action="published",
                                actor=actor,
                                detail={
                                    "version": item.version,
                                    "format": item.package_format.value,
                                    "arch": item.arch.value,
                                    "sha256": item.sha256,
                                    "object_key": item.object_key,
                                },
                                created_at=now,
                            )
                        )
                        if item.staging_id:
                            connection.execute(
                                update(upload_staging)
                                .where(upload_staging.c.staging_id == item.staging_id)
                                .values(state="committed", updated_at=now)
                            )
                    state_values: dict[str, Any] = {
                        "last_checked_at": now,
                        "last_success_at": now,
                        "next_check_at": to_mysql(next_check_at),
                        "consecutive_failures": 0,
                        "locked_by": None,
                        "locked_until": None,
                        "updated_at": now,
                    }
                    if last_version:
                        state_values["last_published_version"] = last_version
                    connection.execute(
                        update(app_collect_state)
                        .where(app_collect_state.c.app_id == app_id)
                        .values(**state_values)
                    )
                return ids
            except OperationalError as exc:
                if _is_deadlock(exc) and attempt < 2:
                    self._logger.warning("retrying publish transaction after deadlock", extra={"context": {"app_id": app_id}})
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise DatabaseError(f"cannot publish packages for {app_id}: {exc}") from exc
            except SQLAlchemyError as exc:
                raise DatabaseError(f"cannot publish packages for {app_id}: {exc}") from exc
        return ids

    # ------------------------------------------------------------------
    # Staging and cleanup
    # ------------------------------------------------------------------

    def begin_staging(
        self,
        *,
        staging_id: str,
        job_id: str,
        app_id: str,
        object_key: str,
        sha256: str,
        size: int,
    ) -> None:
        now = self._now()
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    insert(upload_staging).values(
                        staging_id=staging_id,
                        job_id=job_id,
                        app_id=app_id,
                        object_key=object_key,
                        sha256=sha256,
                        size_bytes=size,
                        state="pending",
                        created_at=now,
                        updated_at=now,
                    )
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot create upload staging row: {exc}") from exc

    def mark_staging(self, staging_id: str, state: str, error_message: str | None = None) -> None:
        try:
            with self._engine.begin() as connection:
                connection.execute(
                    update(upload_staging)
                    .where(upload_staging.c.staging_id == staging_id)
                    .values(
                        state=state,
                        error_message=(error_message or "")[:60000] or None,
                        updated_at=self._now(),
                    )
                )
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot update upload staging {staging_id}: {exc}") from exc

    def stale_staging(self, *, ttl_hours: int, limit: int = 200) -> list[StagingRecord]:
        cutoff = self._now() - timedelta(hours=ttl_hours)
        statement = (
            select(upload_staging)
            .where(
                upload_staging.c.state.in_(("pending", "uploaded")),
                upload_staging.c.created_at < cutoff,
            )
            .order_by(upload_staging.c.created_at.asc())
            .limit(limit)
        )
        try:
            with self._engine.connect() as connection:
                rows = connection.execute(statement).mappings().all()
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot list stale upload staging rows: {exc}") from exc
        return [_row_to_staging(row) for row in rows]

    # ------------------------------------------------------------------
    # Reviews
    # ------------------------------------------------------------------

    def create_review(
        self,
        *,
        review_id: str,
        app_id: str,
        job_id: str,
        reason: str,
        fingerprint: str,
        summary: str,
        details: Mapping[str, Any] | None = None,
        candidate: Mapping[str, Any] | None = None,
    ) -> bool:
        now = self._now()
        try:
            with self._engine.begin() as connection:
                duplicate = connection.execute(
                    select(review_tasks.c.id).where(
                        review_tasks.c.fingerprint == fingerprint,
                        review_tasks.c.status == "pending",
                    )
                ).first()
                if duplicate is not None:
                    return False
                connection.execute(
                    insert(review_tasks).values(
                        review_id=review_id,
                        app_id=app_id,
                        job_id=job_id,
                        reason=reason,
                        fingerprint=fingerprint,
                        status="pending",
                        summary=summary[:60000],
                        details=dict(details or {}),
                        candidate=dict(candidate or {}),
                        created_at=now,
                    )
                )
                return True
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot create review task: {exc}") from exc

    def pending_review_count(self, app_id: str | None = None) -> int:
        statement = select(review_tasks.c.id).where(review_tasks.c.status == "pending")
        if app_id:
            statement = statement.where(review_tasks.c.app_id == app_id)
        try:
            with self._engine.connect() as connection:
                return len(connection.execute(statement).all())
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot count pending reviews: {exc}") from exc

    # ------------------------------------------------------------------
    # Logs
    # ------------------------------------------------------------------

    def insert_logs(self, entries: Sequence[Mapping[str, Any]]) -> int:
        if not entries:
            return 0
        rows: list[dict[str, Any]] = []
        for entry in entries:
            rows.append(
                {
                    "ts": to_mysql(entry.get("ts") or utcnow()),
                    "run_id": entry.get("run_id"),
                    "job_id": entry.get("job_id"),
                    "app_id": entry.get("app_id"),
                    "level": str(entry.get("level") or "INFO")[:10],
                    "stage": (str(entry["stage"])[:40] if entry.get("stage") else None),
                    "message": str(entry.get("message") or "")[:60000],
                    "context": entry.get("context") or None,
                }
            )
        try:
            with self._engine.begin() as connection:
                connection.execute(insert(collector_logs), rows)
            return len(rows)
        except SQLAlchemyError as exc:
            raise DatabaseError(f"cannot persist collector logs: {exc}") from exc
