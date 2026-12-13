"""End-to-end pipeline behaviour with real packages and fake MySQL/COS."""

from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from collector.db.repository import AppRecord
from collector.errors import DatabaseError, SignatureError
from collector.models import Artifact, JobStatus, PackageFormat, ReviewReason, TargetArch
from collector.storage.cos import CosStorage
from tests.support import (
    DEB_FIXTURE,
    DPKG_AVAILABLE,
    RPM_FIXTURE,
    FailingScanner,
    FakeCosBackend,
    FakeRepository,
    build_app,
    build_settings,
    make_http,
    make_pipeline,
    make_storage,
    mirror_app,
    published_release,
    serve_bytes,
)

pytestmark = pytest.mark.skipif(
    not DPKG_AVAILABLE, reason="dpkg-deb is required for DEB pipeline tests"
)

DEB_BYTES = DEB_FIXTURE.read_bytes()
DEB_SHA = hashlib.sha256(DEB_BYTES).hexdigest()


def _record(app_id: str = "sample-app") -> AppRecord:
    return AppRecord(
        id=app_id,
        name="示例应用",
        rule_path=f"config/apps/{app_id}.yaml",
        check_interval_seconds=3600,
        enabled=True,
    )


def _package_handler(checksum: str | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(".sha256"):
            digest = checksum if checksum is not None else DEB_SHA
            return serve_bytes(f"{digest}  sample-app_1.2.3-1_amd64.deb\n".encode())
        if request.url.path.endswith(".deb"):
            return serve_bytes(DEB_BYTES)
        return httpx.Response(404)

    return handler


def _review_reasons(repo: FakeRepository) -> list[str]:
    return [str(review["reason"]) for review in repo.reviews]


def _staging_states(repo: FakeRepository) -> list[str]:
    return [row["state"] for row in repo.staging]


async def test_mirror_publish_uploads_to_cos_and_commits(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, backend = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0001", trigger="test")

    assert outcome.status is JobStatus.SUCCESS
    assert outcome.published_count == 1
    assert outcome.detected_version == "1.2.3"
    assert len(repo.releases) == 1
    release = repo.releases[0]
    assert release.version == "1.2.3"
    assert release.package_version == "1.2.3-1"
    assert release.sha256 == DEB_SHA
    assert release.object_key and release.object_key in backend.objects
    assert backend.objects[release.object_key][0] == DEB_BYTES
    assert _staging_states(repo) == ["committed"]
    assert repo.job_results
    assert repo.job_results[next(iter(repo.job_results))]["status"] == "success"


async def test_second_run_is_up_to_date(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    repo.releases.append(
        published_release(sha256=DEB_SHA, version="1.2.3", package_version="1.2.3-1")
    )
    storage, _ = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0002", trigger="due")

    assert outcome.status is JobStatus.SUCCESS
    assert outcome.published_count == 0
    assert outcome.result["reason"] == "up_to_date"
    assert len(repo.releases) == 1
    assert repo.staging == []


async def test_upstream_distribution_never_uploads(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, backend = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(build_app(), _record(), run_id="run-0003", trigger="all")

    assert outcome.status is JobStatus.SUCCESS
    assert outcome.published_count == 1
    assert repo.releases[0].object_key is None
    assert backend.objects == {}
    assert repo.staging == []


async def test_manual_distribution_requires_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, _ = make_storage(settings)

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("manual publications must not download")

    http = make_http(settings, handler)
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(
        build_app(distribution="manual"), _record(), run_id="run-0004", trigger="test"
    )

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert outcome.published_count == 0
    assert _review_reasons(repo) == [ReviewReason.MANUAL_PUBLICATION_REQUIRED.value]


async def test_hash_mismatch_creates_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, _ = make_storage(settings)
    app = build_app(
        sources=[
            {
                "name": "direct",
                "kind": "direct",
                "url": "https://testserver/sample-app_1.2.3-1_amd64.deb",
                "sha256_url_template": "https://testserver/sample-app_1.2.3-1_amd64.deb.sha256",
            }
        ]
    )
    http = make_http(settings, _package_handler(checksum="0" * 64))
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(app, _record(), run_id="run-0005", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert outcome.published_count == 0
    assert _review_reasons(repo) == [ReviewReason.HASH_MISMATCH.value]
    assert repo.releases == []


async def test_malware_detection_creates_review_and_blocks_upload(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, backend = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage, scanner=FailingScanner())

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0006", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.MALWARE_DETECTED.value]
    assert backend.objects == {}
    assert repo.releases == []


async def test_same_version_with_new_hash_creates_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    repo.releases.append(
        published_release(sha256="0" * 64, version="1.2.3", package_version="1.2.3-1")
    )
    storage, _ = make_storage(settings)
    app = build_app(
        sources=[
            {
                "name": "direct",
                "kind": "direct",
                "url": "https://testserver/sample-app_1.2.3-1_amd64.deb",
                "sha256_url_template": "https://testserver/sample-app_1.2.3-1_amd64.deb.sha256",
                "match": {"version_from_filename": r"sample-app_([0-9.]+)-1_amd64\.deb$"},
            }
        ]
    )
    http = make_http(settings, _package_handler(checksum=DEB_SHA))
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(app, _record(), run_id="run-0007", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.SAME_VERSION_DIFFERENT_HASH.value]
    assert len(repo.releases) == 1


async def test_version_regression_creates_review_without_download(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    repo.releases.append(
        published_release(version="2.0.0", package_version="2.0.0-1", sha256="0" * 64)
    )
    storage, _ = make_storage(settings)

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("a regression must not download anything")

    http = make_http(settings, handler)
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0008", trigger="due")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.VERSION_REGRESSION.value]
    assert repo.releases and len(repo.releases) == 1


async def test_domain_change_creates_review_before_download(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    repo.releases.append(
        published_release(
            version="1.0.0",
            package_version="1.0.0-1",
            sha256="0" * 64,
            source_host="old.example.com",
        )
    )
    storage, _ = make_storage(settings)

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("a domain change must block the download")

    http = make_http(settings, handler)
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0009", trigger="due")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.DOMAIN_CHANGED.value]


async def test_filename_architecture_mismatch_creates_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, _ = make_storage(settings)
    app = build_app(
        sources=[
            {
                "name": "direct",
                "kind": "direct",
                "url": "https://testserver/sample-app_1.2.3-1_amd64.deb",
                "format": "deb",
                "arch": "aarch64",
            }
        ]
    )
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(app, _record(), run_id="run-0010", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.ARCH_CHANGED.value]


async def test_missing_architecture_coverage_creates_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    repo.releases.extend(
        [
            published_release(version="1.0.0", package_version="1.0.0-1", sha256="0" * 64),
            published_release(
                version="1.0.0",
                package_version="1.0.0-1",
                sha256="1" * 64,
                arch=TargetArch.AARCH64,
                release_id=2,
            ),
        ]
    )
    storage, _ = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0011", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert ReviewReason.ARCH_MISSING.value in _review_reasons(repo)
    assert outcome.published_count == 1


async def test_database_failure_keeps_upload_recoverable(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    repo.fail_publish_with = DatabaseError("simulated transaction failure")
    storage, backend = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0012", trigger="test")

    assert outcome.status is JobStatus.FAILED
    assert outcome.published_count == 0
    assert repo.releases == []
    assert _staging_states(repo) == ["uploaded"]
    assert len(backend.objects) == 1


async def test_cos_failure_aborts_staging_and_fails_job(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    backend = FakeCosBackend()
    backend.fail_upload = True
    storage = CosStorage(
        settings.cos.model_copy(update={"enabled": True, "multipart_threshold_bytes": 10**9}),
        backend=backend,
    )
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0013", trigger="test")

    assert outcome.status is JobStatus.FAILED
    assert outcome.error_code == "storage_error"
    assert _staging_states(repo) == ["aborted"]
    assert repo.releases == []


async def test_selection_marks_ambiguous_candidates() -> None:
    settings = build_settings()
    repo = FakeRepository()
    storage, _ = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)
    app = build_app()

    def artifact(sha: str, url: str) -> Artifact:
        return Artifact(
            version="1.2.3",
            url=url,
            filename="sample-app_1.2.3-1_amd64.deb",
            package_format=PackageFormat.DEB,
            arch=TargetArch.X86_64,
            sha256=sha,
            source_name="direct",
        )

    selection = pipeline.select(
        app,
        [
            artifact("a" * 64, "https://testserver/a.deb"),
            artifact("b" * 64, "https://testserver/b.deb"),
        ],
        [],
    )
    assert selection.ambiguous
    assert selection.fetch == []


async def test_selection_respects_pin_and_min_version() -> None:
    settings = build_settings()
    repo = FakeRepository()
    storage, _ = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)
    app = build_app(release={"pin_version": "1.2.3", "min_version": "1.2.0"})

    def artifact(version: str) -> Artifact:
        return Artifact(
            version=version,
            url=f"https://testserver/sample-app_{version}_amd64.deb",
            filename=f"sample-app_{version}_amd64.deb",
            package_format=PackageFormat.DEB,
            arch=TargetArch.X86_64,
            source_name="direct",
        )

    selection = pipeline.select(app, [artifact("1.2.3"), artifact("1.3.0")], [])
    assert [item.artifact.version for item in selection.fetch] == ["1.2.3"]
    assert selection.latest_version == "1.2.3"


async def test_download_limit_creates_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, _ = make_storage(settings)
    http = make_http(settings, _package_handler())
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(
        mirror_app(limits={"max_download_bytes": 10}),
        _record(),
        run_id="run-0014",
        trigger="test",
    )

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.DOWNLOAD_TOO_LARGE.value]


async def test_invalid_package_creates_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, _ = make_storage(settings)

    def handler(request: httpx.Request) -> httpx.Response:
        return serve_bytes(b"<html><body>404 not found</body></html>")

    http = make_http(settings, handler)
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(mirror_app(), _record(), run_id="run-0015", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.INVALID_PACKAGE.value]


async def test_upstream_and_package_version_mismatch_creates_review(tmp_path: Path) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, _ = make_storage(settings)
    app = mirror_app(
        sources=[
            {
                "name": "direct",
                "kind": "direct",
                "url": "https://testserver/sample-app_9.9.9-1_amd64.deb",
                "format": "deb",
                "arch": "x86_64",
                "match": {"version_from_filename": r"sample-app_([0-9.]+)-1_amd64\.deb$"},
            }
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return serve_bytes(DEB_BYTES)

    http = make_http(settings, handler)
    pipeline = make_pipeline(settings, repo, http, storage=storage)

    outcome = await pipeline.run_app(app, _record(), run_id="run-0016", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.METADATA_MISMATCH.value]


async def test_rpm_signature_failure_creates_review(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    settings = build_settings(work_dir=tmp_path)
    repo = FakeRepository()
    storage, _ = make_storage(settings)
    rpm_bytes = RPM_FIXTURE.read_bytes()
    app = build_app(
        formats=["rpm"],
        architectures=["all"],
        sources=[
            {
                "name": "direct",
                "kind": "direct",
                "url": "https://testserver/basesystem-11-13.el9.noarch.rpm",
                "format": "rpm",
                "match": {"version_from_filename": r"basesystem-([0-9]+)-13\.el9\.noarch\.rpm$"},
            }
        ],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return serve_bytes(rpm_bytes)

    http = make_http(settings, handler)
    pipeline = make_pipeline(settings, repo, http, storage=storage)
    monkeypatch.setattr(
        pipeline._integrity,
        "verify_rpm_signature",
        AsyncMock(side_effect=SignatureError("bad signature")),
    )

    outcome = await pipeline.run_app(app, _record(), run_id="run-0017", trigger="test")

    assert outcome.status is JobStatus.NEEDS_REVIEW
    assert _review_reasons(repo) == [ReviewReason.SIGNATURE_INVALID.value]
