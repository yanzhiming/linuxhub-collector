"""Integration: repository contract against a real MySQL 8.0 instance.

Opt-in: set ``LINUXHUB_TEST_MYSQL_DSN`` (for example
``mysql+pymysql://linuxhub:secret@127.0.0.1:3306/linuxhub_ci``).  The test
creates the agreed contract tables with ``checkfirst=True`` and removes its own
rows afterwards; production schema changes remain owned by the Server project.
"""

from __future__ import annotations

import os
from datetime import timedelta

import pytest
from sqlalchemy import create_engine, delete

from collector.db.repository import CollectorRepository, PublishInput
from collector.db.schema import (
    app_collect_state,
    apps,
    collect_jobs,
    collector_logs,
    collector_runs,
    metadata,
    package_releases,
    release_audit,
    review_tasks,
    upload_staging,
)
from collector.models import DistributionMode, PackageFormat, TargetArch
from collector.util.ids import new_job_id, new_run_id, new_staging_id
from collector.util.time import to_mysql, utcnow

pytestmark = pytest.mark.mysql

DSN = os.environ.get("LINUXHUB_TEST_MYSQL_DSN")

requires_mysql = pytest.mark.skipif(not DSN, reason="LINUXHUB_TEST_MYSQL_DSN is not set")


def _clean(engine, app_id: str) -> None:
    with engine.begin() as connection:
        for table in (
            collector_logs,
            review_tasks,
            upload_staging,
            release_audit,
            package_releases,
            collect_jobs,
            collector_runs,
            app_collect_state,
            apps,
        ):
            if table is apps:
                connection.execute(delete(table).where(table.c.id == app_id))
            elif table.c.get("app_id") is not None:
                connection.execute(delete(table).where(table.c.app_id == app_id))


@requires_mysql
def test_repository_contract() -> None:
    assert DSN is not None
    engine = create_engine(DSN, future=True)
    app_id = "ci-app"
    run_id = new_run_id()
    job_id = new_job_id()
    staging_id = new_staging_id()
    try:
        metadata.create_all(engine, checkfirst=True)
        _clean(engine, app_id)
        now = to_mysql(utcnow())
        with engine.begin() as connection:
            connection.execute(
                apps.insert().values(
                    id=app_id,
                    name="CI app",
                    enabled=True,
                    rule_path="config/apps/ci-app.yaml",
                    check_interval_seconds=3600,
                    created_at=now,
                    updated_at=now,
                )
            )

        repository = CollectorRepository(engine)
        repository.ping()
        assert repository.schema_issues() == []

        repository.start_run(run_id, "all", "ci-host", "0.1.0")
        records = repository.list_apps(app_ids=[app_id])
        assert [record.id for record in records] == [app_id]

        assert repository.claim_app(app_id, run_id, 60) is True
        assert repository.claim_app(app_id, run_id, 60) is False
        repository.release_app(app_id, run_id)

        repository.start_job(job_id, run_id, app_id, "all")
        repository.begin_staging(
            staging_id=staging_id,
            job_id=job_id,
            app_id=app_id,
            object_key="linuxhub/packages/ci-app/1.0.0/deb/x86_64/abc/ci-app.deb",
            sha256="a" * 64,
            size=123,
        )
        repository.publish(
            job_id=job_id,
            app_id=app_id,
            releases=[
                PublishInput(
                    version="1.0.0",
                    package_version="1.0.0-1",
                    package_name="ci-app",
                    version_scheme="dpkg",
                    package_format=PackageFormat.DEB,
                    arch=TargetArch.X86_64,
                    filename="ci-app_1.0.0-1_amd64.deb",
                    size=123,
                    sha256="a" * 64,
                    distribution=DistributionMode.MIRROR,
                    object_key="linuxhub/packages/ci-app/1.0.0/deb/x86_64/abc/ci-app.deb",
                    object_url="https://example.com/ci-app.deb",
                    upstream_url="https://example.com/ci-app_1.0.0-1_amd64.deb",
                    source_name="direct",
                    metadata={"source_host": "example.com"},
                    staging_id=staging_id,
                )
            ],
            actor="ci",
            next_check_at=utcnow() + timedelta(hours=6),
            last_version="1.0.0",
        )

        releases = repository.published_releases(app_id)
        assert len(releases) == 1
        assert releases[0].sha256 == "a" * 64
        assert repository.find_release_by_sha(app_id, "a" * 64) is not None
        assert repository.object_key_is_published(releases[0].object_key or "")
        assert repository.stale_staging(ttl_hours=0) == []

        assert (
            repository.create_review(
                review_id=new_staging_id(),
                app_id=app_id,
                job_id=job_id,
                reason="same_version_different_hash",
                fingerprint="f" * 64,
                summary="ci review",
            )
            is True
        )
        assert (
            repository.create_review(
                review_id=new_staging_id(),
                app_id=app_id,
                job_id=job_id,
                reason="same_version_different_hash",
                fingerprint="f" * 64,
                summary="duplicate",
            )
            is False
        )
        assert repository.pending_review_count(app_id) == 1

        repository.insert_logs(
            [
                {
                    "ts": utcnow(),
                    "run_id": run_id,
                    "job_id": job_id,
                    "app_id": app_id,
                    "level": "INFO",
                    "stage": "publish",
                    "message": "ci log",
                    "context": {"ok": True},
                }
            ]
        )
        repository.finish_job(job_id, status="success", published_count=1, attempts=1)
        repository.record_success(app_id, next_check_at=utcnow() + timedelta(hours=6))
        repository.finish_run(
            run_id,
            status="success",
            apps_total=1,
            apps_succeeded=1,
            apps_failed=0,
            apps_skipped=0,
        )
    finally:
        _clean(engine, app_id)
        engine.dispose()
