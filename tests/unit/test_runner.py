"""Run orchestration: DB selection, locking and per-application isolation."""

from __future__ import annotations

import hashlib
from pathlib import Path

import httpx
import pytest
import yaml

from collector.config.loader import RuleLoader
from collector.db.repository import AppRecord
from collector.pipeline.runner import CollectionRunner
from tests.support import (
    DEB_FIXTURE,
    DPKG_AVAILABLE,
    FakeRepository,
    build_settings,
    make_http,
    make_pipeline,
    mirror_app,
    serve_bytes,
)

pytestmark = pytest.mark.skipif(
    not DPKG_AVAILABLE, reason="dpkg-deb is required for DEB pipeline tests"
)

DEB_BYTES = DEB_FIXTURE.read_bytes()


def _handler(request: httpx.Request) -> httpx.Response:
    if request.url.path.endswith(".deb"):
        return serve_bytes(DEB_BYTES)
    return httpx.Response(404)


def _write_rule(apps: Path, rule) -> None:
    apps.mkdir(parents=True, exist_ok=True)
    (apps / f"{rule.id}.yaml").write_text(
        yaml.safe_dump(rule.model_dump(mode="json", exclude_none=True), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )


def _record(app_id: str) -> AppRecord:
    return AppRecord(
        id=app_id,
        name=app_id,
        rule_path=f"config/apps/{app_id}.yaml",
        check_interval_seconds=3600,
        enabled=True,
    )


async def test_runner_isolates_failures_between_apps(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path / "work")
    apps = tmp_path / "apps"
    _write_rule(apps, mirror_app(id="app-one"))

    repo = FakeRepository()
    repo.app_records = [_record("app-one"), _record("app-without-rule")]
    http = make_http(settings, _handler)
    pipeline = make_pipeline(settings, repo, http)
    runner = CollectionRunner(settings, repo, pipeline, RuleLoader(apps))  # type: ignore[arg-type]

    summary = await runner.run("all")

    assert summary.total == 2
    assert summary.succeeded == 1
    assert summary.failed == 1
    assert summary.status == "partial"
    assert any("app-without-rule" in error for error in summary.errors)
    assert [release.app_id for release in repo.releases] == ["app-one"]
    assert repo.state["app-one"]["status"] == "success"
    assert repo.locks == set()


async def test_runner_skips_locked_app(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path / "work")
    apps = tmp_path / "apps"
    _write_rule(apps, mirror_app(id="app-one"))

    repo = FakeRepository()
    repo.app_records = [_record("app-one")]
    repo.locks.add("app-one")
    http = make_http(settings, _handler)
    pipeline = make_pipeline(settings, repo, http)
    runner = CollectionRunner(settings, repo, pipeline, RuleLoader(apps))  # type: ignore[arg-type]

    summary = await runner.run("due")

    assert summary.total == 1
    assert summary.skipped == 1
    assert summary.succeeded == 0
    assert summary.failed == 0
    assert summary.status == "success"
    assert repo.releases == []


async def test_runner_records_success_state(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path / "work")
    apps = tmp_path / "apps"
    _write_rule(apps, mirror_app(id="app-one"))

    repo = FakeRepository()
    repo.app_records = [_record("app-one")]
    http = make_http(settings, _handler)
    pipeline = make_pipeline(settings, repo, http)
    runner = CollectionRunner(settings, repo, pipeline, RuleLoader(apps))  # type: ignore[arg-type]

    summary = await runner.run("due")

    assert summary.status == "success"
    assert repo.state["app-one"]["version"] == "1.2.3"
    assert repo.releases[0].sha256 == hashlib.sha256(DEB_BYTES).hexdigest()
