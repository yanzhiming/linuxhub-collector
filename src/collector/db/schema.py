"""SQLAlchemy Core definitions mirroring the Server project's Drizzle schema.

The collector never issues DDL against production.  These tables exist so the
collector can write DML with typed columns and so ``doctor`` can verify that the
deployed schema matches the agreed contract (see docs/database-contract.md).
"""

from __future__ import annotations

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects import mysql

MYSQL_OPTIONS = {"mysql_engine": "InnoDB", "mysql_charset": "utf8mb4"}
_DATETIME = DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql")

metadata = MetaData()

apps = Table(
    "apps",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(200), nullable=False),
    Column("enabled", Boolean, nullable=False, server_default=text("1")),
    Column("rule_path", String(255), nullable=False),
    Column("check_interval_seconds", Integer, nullable=False, server_default=text("21600")),
    Column("created_at", _DATETIME, nullable=False),
    Column("updated_at", _DATETIME, nullable=False),
    **MYSQL_OPTIONS,
)

app_collect_state = Table(
    "app_collect_state",
    metadata,
    Column(
        "app_id",
        String(64),
        ForeignKey("apps.id", ondelete="CASCADE", name="fk_app_collect_state_app"),
        primary_key=True,
    ),
    Column("last_checked_at", _DATETIME),
    Column("last_success_at", _DATETIME),
    Column("next_check_at", _DATETIME),
    Column("last_published_version", String(120)),
    Column("consecutive_failures", Integer, nullable=False, server_default=text("0")),
    Column("locked_by", String(64)),
    Column("locked_until", _DATETIME),
    Column("updated_at", _DATETIME, nullable=False),
    Index("ix_app_collect_state_next_check_at", "next_check_at"),
    Index("ix_app_collect_state_locked_until", "locked_until"),
    **MYSQL_OPTIONS,
)

collector_runs = Table(
    "collector_runs",
    metadata,
    Column("run_id", String(26), primary_key=True),
    Column("mode", String(16), nullable=False),
    Column("status", String(16), nullable=False),
    Column("hostname", String(255), nullable=False),
    Column("collector_version", String(32), nullable=False),
    Column("apps_total", Integer, nullable=False, server_default=text("0")),
    Column("apps_succeeded", Integer, nullable=False, server_default=text("0")),
    Column("apps_failed", Integer, nullable=False, server_default=text("0")),
    Column("apps_skipped", Integer, nullable=False, server_default=text("0")),
    Column("error_summary", Text),
    Column("started_at", _DATETIME, nullable=False),
    Column("finished_at", _DATETIME),
    Column("created_at", _DATETIME, nullable=False),
    **MYSQL_OPTIONS,
)

collect_jobs = Table(
    "collect_jobs",
    metadata,
    Column("job_id", String(26), primary_key=True),
    Column("run_id", String(26), nullable=False),
    Column("app_id", String(64), nullable=False),
    Column("trigger", String(16), nullable=False),
    Column("status", String(24), nullable=False),
    Column("source_name", String(64)),
    Column("detected_version", String(120)),
    Column("published_count", Integer, nullable=False, server_default=text("0")),
    Column("review_count", Integer, nullable=False, server_default=text("0")),
    Column("attempts", Integer, nullable=False, server_default=text("0")),
    Column("error_code", String(64)),
    Column("error_message", Text),
    Column("duration_ms", Integer),
    Column("result", JSON),
    Column("started_at", _DATETIME, nullable=False),
    Column("finished_at", _DATETIME),
    Column("created_at", _DATETIME, nullable=False),
    Index("ix_collect_jobs_run_id", "run_id"),
    Index("ix_collect_jobs_app_id", "app_id"),
    Index("ix_collect_jobs_status", "status"),
    **MYSQL_OPTIONS,
)

package_releases = Table(
    "package_releases",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("app_id", String(64), nullable=False),
    Column("version", String(120), nullable=False),
    Column("package_version", String(160), nullable=False),
    Column("package_name", String(200), nullable=False),
    Column("version_scheme", String(8), nullable=False),
    Column("format", String(8), nullable=False),
    Column("arch", String(24), nullable=False),
    Column("filename", String(255), nullable=False),
    Column("size_bytes", BigInteger, nullable=False),
    Column("sha256", String(64), nullable=False),
    Column("distribution", String(20), nullable=False),
    Column("object_key", String(512)),
    Column("object_url", String(1024)),
    Column("upstream_url", Text, nullable=False),
    Column("source_name", String(64)),
    Column("artifact_metadata", JSON),
    Column("status", String(16), nullable=False, server_default=text("'published'")),
    Column("published_at", _DATETIME),
    Column("created_at", _DATETIME, nullable=False),
    Column("updated_at", _DATETIME, nullable=False),
    UniqueConstraint(
        "app_id", "format", "arch", "version", name="uq_package_releases_app_format_arch_version"
    ),
    Index("ix_package_releases_app_id", "app_id"),
    Index("ix_package_releases_sha256", "sha256"),
    Index("ix_package_releases_status", "status"),
    **MYSQL_OPTIONS,
)

release_audit = Table(
    "release_audit",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("app_id", String(64), nullable=False),
    Column("release_id", BigInteger),
    Column("job_id", String(26)),
    Column("action", String(32), nullable=False),
    Column("actor", String(64), nullable=False),
    Column("detail", JSON),
    Column("created_at", _DATETIME, nullable=False),
    Index("ix_release_audit_app_id", "app_id"),
    Index("ix_release_audit_job_id", "job_id"),
    **MYSQL_OPTIONS,
)

review_tasks = Table(
    "review_tasks",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("review_id", String(26), nullable=False, unique=True),
    Column("app_id", String(64), nullable=False),
    Column("job_id", String(26)),
    Column("reason", String(48), nullable=False),
    Column("fingerprint", String(64), nullable=False),
    Column("status", String(16), nullable=False, server_default=text("'pending'")),
    Column("summary", Text, nullable=False),
    Column("details", JSON),
    Column("candidate", JSON),
    Column("created_at", _DATETIME, nullable=False),
    Column("resolved_at", _DATETIME),
    Column("resolved_by", String(64)),
    Column("resolution_note", Text),
    Index("ix_review_tasks_app_id", "app_id"),
    Index("ix_review_tasks_status", "status"),
    Index("ix_review_tasks_fingerprint", "fingerprint"),
    **MYSQL_OPTIONS,
)

upload_staging = Table(
    "upload_staging",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("staging_id", String(26), nullable=False, unique=True),
    Column("job_id", String(26), nullable=False),
    Column("app_id", String(64), nullable=False),
    Column("object_key", String(512), nullable=False),
    Column("sha256", String(64), nullable=False),
    Column("size_bytes", BigInteger, nullable=False),
    Column("state", String(16), nullable=False, server_default=text("'pending'")),
    Column("error_message", Text),
    Column("created_at", _DATETIME, nullable=False),
    Column("updated_at", _DATETIME, nullable=False),
    Index("ix_upload_staging_state", "state"),
    Index("ix_upload_staging_job_id", "job_id"),
    Index("ix_upload_staging_object_key", "object_key"),
    **MYSQL_OPTIONS,
)

collector_logs = Table(
    "collector_logs",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("ts", _DATETIME, nullable=False),
    Column("run_id", String(26)),
    Column("job_id", String(26)),
    Column("app_id", String(64)),
    Column("level", String(10), nullable=False),
    Column("stage", String(40)),
    Column("message", Text, nullable=False),
    Column("context", JSON),
    Index("ix_collector_logs_ts", "ts"),
    Index("ix_collector_logs_run_id", "run_id"),
    Index("ix_collector_logs_job_id", "job_id"),
    **MYSQL_OPTIONS,
)

REQUIRED_TABLES = (
    apps,
    app_collect_state,
    collector_runs,
    collect_jobs,
    package_releases,
    release_audit,
    review_tasks,
    upload_staging,
    collector_logs,
)
