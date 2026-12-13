"""Cleanup of stale temporary directories and orphaned COS objects."""

from __future__ import annotations

import os
import time
from pathlib import Path

from collector.pipeline.cleanup import CleanupService
from tests.support import FakeRepository, build_settings, make_storage, published_release


def _staging_row(repo: FakeRepository, key: str, sha: str, size: int, staging_id: str) -> None:
    repo.begin_staging(
        staging_id=staging_id,
        job_id="job-0001",
        app_id="sample-app",
        object_key=key,
        sha256=sha,
        size=size,
    )


async def test_cleanup_removes_temp_dirs_and_orphans(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    runs = tmp_path / "runs"
    stale = runs / "stale-run"
    fresh = runs / "fresh-run"
    stale.mkdir(parents=True)
    fresh.mkdir(parents=True)
    old = time.time() - 72 * 3600
    os.utime(stale, (old, old))

    repo = FakeRepository()
    storage, backend = make_storage(settings)

    orphan_key = "linuxhub/packages/sample-app/1.0.0/deb/x86_64/abc/orphan.deb"
    missing_key = "linuxhub/packages/sample-app/1.0.0/deb/x86_64/def/missing.deb"
    published_key = "linuxhub/packages/sample-app/1.0.0/deb/x86_64/ghi/published.deb"

    backend.objects[orphan_key] = (b"payload", {"sha256": "a" * 64})
    _staging_row(repo, orphan_key, "a" * 64, len(b"payload"), "staging-orphan")
    _staging_row(repo, missing_key, "b" * 64, 12, "staging-missing")
    _staging_row(repo, published_key, "c" * 64, 10, "staging-published")
    repo.releases.append(published_release(object_key=published_key))

    report = await CleanupService(settings, repo, storage).run()

    assert report.temp_dirs_removed == 1
    assert not stale.exists()
    assert fresh.exists()
    assert report.staging_scanned == 3
    assert report.objects_deleted == 1
    assert report.objects_missing == 1
    assert report.rows_committed == 1
    assert report.rows_orphaned == 2
    assert orphan_key not in backend.objects
    assert report.errors == []


async def test_cleanup_dry_run_changes_nothing(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    runs = tmp_path / "runs"
    stale = runs / "stale-run"
    stale.mkdir(parents=True)
    old = time.time() - 72 * 3600
    os.utime(stale, (old, old))

    repo = FakeRepository()
    storage, backend = make_storage(settings)
    key = "linuxhub/packages/sample-app/1.0.0/deb/x86_64/abc/orphan.deb"
    backend.objects[key] = (b"payload", {"sha256": "a" * 64})
    _staging_row(repo, key, "a" * 64, len(b"payload"), "staging-orphan")

    report = await CleanupService(settings, repo, storage).run(dry_run=True)

    assert report.dry_run is True
    assert report.temp_dirs_removed == 1
    assert stale.exists()
    assert report.objects_deleted == 1
    assert key in backend.objects
    assert repo.staging[0]["state"] == "pending"
