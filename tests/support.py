"""Test support: settings/app factories, fake MySQL repository and COS backend."""

from __future__ import annotations

import copy
import os
import shutil
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from qcloud_cos.cos_exception import CosServiceError

from collector.config.schema import AppRule
from collector.db.repository import AppRecord, PublishInput, StagingRecord, StoredRelease
from collector.errors import ReleaseConflict
from collector.http.client import HttpClient
from collector.http.security import DomainAllowlist, UrlGuard
from collector.models import DistributionMode, PackageFormat, TargetArch
from collector.packages.inspector import PackageInspector
from collector.pipeline.core import CollectionPipeline
from collector.security.integrity import IntegrityVerifier
from collector.security.scan import MalwareScanner
from collector.settings import (
    CosSettings,
    HttpSettings,
    MySQLSettings,
    PolicySettings,
    SecuritySettings,
    Settings,
    ToolSettings,
)
from collector.storage.cos import CosStorage

FIXTURES = Path(__file__).parent / "fixtures"
PACKAGE_FIXTURES = FIXTURES / "packages"
DEB_FIXTURE = PACKAGE_FIXTURES / "sample-app_1.2.3-1_amd64.deb"
RPM_FIXTURE = PACKAGE_FIXTURES / "basesystem-11-13.el9.noarch.rpm"

DPKG_DEB = os.environ.get("LINUXHUB_TEST_DPKG_DEB") or shutil.which("dpkg-deb")
DPKG_AVAILABLE = bool(DPKG_DEB)
RPM_AVAILABLE = shutil.which("rpm") is not None

_DEFAULT_DOMAINS = (
    "testserver",
    "localhost",
    "127.0.0.1",
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "example.com",
    "downloads.example.com",
)


def build_settings(**overrides: Any) -> Settings:
    settings = Settings(
        env="development",
        log_format="json",
        work_dir=Path("/tmp/linuxhub-tests"),
        http=HttpSettings(
            allow_http=True,
            allow_private_networks=True,
            retries=1,
            backoff_base_seconds=0.01,
            backoff_max_seconds=0.05,
            timeout_seconds=5,
            download_timeout_seconds=15,
            max_download_bytes=50 * 1024 * 1024,
            max_api_bytes=10 * 1024 * 1024,
            max_repo_bytes=20 * 1024 * 1024,
            domain_allowlist=_DEFAULT_DOMAINS,
        ),
        mysql=MySQLSettings(),
        cos=CosSettings(
            enabled=False,
            secret_id="test-id",
            secret_key="test-key",
            bucket="test-bucket",
            region="ap-guangzhou",
            prefix="linuxhub/packages",
            multipart_threshold_bytes=1,
            part_size_bytes=1024 * 1024,
            max_retries=0,
        ),
        security=SecuritySettings(clamav_required=False, clamav_bin="clamav-not-installed"),
        tools=ToolSettings(dpkg_deb_bin=DPKG_DEB or "dpkg-deb", rpm_bin="rpm"),
        policy=PolicySettings(staging_ttl_hours=72, temp_cleanup_hours=24),
    )
    if overrides:
        settings = settings.model_copy(update=overrides)
    return settings


_BASE_APP: dict[str, Any] = {
    "schema_version": 1,
    "id": "sample-app",
    "name": "示例应用",
    "name_en": "Sample App",
    "website": "https://example.com",
    "category": "utilities",
    "developer": {"name": "Example Dev", "url": "https://example.com/dev"},
    "license": {"type": "open_source", "spdx": "MIT"},
    "distribution": "upstream",
    "formats": ["deb"],
    "architectures": ["x86_64", "aarch64", "all"],
    "check_interval": "6h",
    "version_scheme": "auto",
    "sources": [
        {
            "name": "direct",
            "kind": "direct",
            "url": "https://testserver/sample-app_1.2.3-1_amd64.deb",
            "format": "deb",
            "arch": "x86_64",
            "match": {"version_from_filename": "sample-app_([0-9.]+)-1_amd64\\.deb$"},
        }
    ],
}


def _deep_merge(target: dict[str, Any], updates: Mapping[str, Any]) -> dict[str, Any]:
    for key, value in updates.items():
        if isinstance(value, Mapping) and isinstance(target.get(key), dict):
            _deep_merge(target[key], value)
        else:
            target[key] = copy.deepcopy(value)
    return target


def build_app(**overrides: Any) -> AppRule:
    payload = copy.deepcopy(_BASE_APP)
    _deep_merge(payload, overrides)
    return AppRule.model_validate(payload)


def mirror_app(**overrides: Any) -> AppRule:
    payload: dict[str, Any] = {
        "distribution": "mirror",
        "redistribution": {
            "allowed": True,
            "basis": "MIT permits redistribution.",
            "evidence_url": "https://example.com/LICENSE",
            "reviewed_by": "tests",
            "reviewed_at": "2025-01-01",
        },
    }
    _deep_merge(payload, overrides)
    return build_app(**payload)


def make_url_guard(settings: Settings) -> UrlGuard:
    return UrlGuard(
        DomainAllowlist(settings.http.domain_allowlist),
        allow_http=True,
        allow_private_networks=True,
    )


Handler = Callable[[httpx.Request], httpx.Response]


def make_http(
    settings: Settings,
    handler: Handler,
    *,
    guard: UrlGuard | None = None,
) -> HttpClient:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)
    return HttpClient(settings.http, guard or make_url_guard(settings), client=client)


def serve_bytes(
    body: bytes,
    *,
    status: int = 200,
    headers: Mapping[str, str] | None = None,
) -> httpx.Response:
    return httpx.Response(
        status,
        content=body,
        headers={"content-length": str(len(body)), **(headers or {})},
    )


class FakeCosBackend:
    """In-memory COS protocol implementation (single + multipart)."""

    def __init__(self) -> None:
        self.objects: dict[str, tuple[bytes, dict[str, str]]] = {}
        self.multipart: dict[str, dict[str, Any]] = {}
        self.aborted: list[str] = []
        self.fail_upload = False

    def head_object(self, **kwargs: Any) -> dict[str, Any]:
        key = kwargs["Key"]
        if key not in self.objects:
            raise CosServiceError("HEAD", {"code": "NoSuchKey", "message": "missing"}, 404)
        body, metadata = self.objects[key]
        return {
            "Content-Length": str(len(body)),
            "x-cos-meta-": dict(metadata),
            "ETag": '"etag"',
        }

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        if self.fail_upload:
            raise CosServiceError("PUT", {"code": "ServiceError", "message": "boom"}, 500)
        body = kwargs["Body"]
        if hasattr(body, "read"):
            body = body.read()
        self.objects[kwargs["Key"]] = (bytes(body), dict(kwargs.get("Metadata") or {}))
        return {"ETag": '"etag"'}

    def create_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
        upload_id = f"upload-{len(self.multipart) + 1}"
        self.multipart[upload_id] = {
            "key": kwargs["Key"],
            "metadata": dict(kwargs.get("Metadata") or {}),
            "parts": {},
        }
        return {"UploadId": upload_id}

    def upload_part(self, **kwargs: Any) -> dict[str, Any]:
        upload = self.multipart[kwargs["UploadId"]]
        upload["parts"][int(kwargs["PartNumber"])] = bytes(kwargs["Body"])
        return {"ETag": f'"part-{kwargs["PartNumber"]}"'}

    def complete_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
        upload_id = kwargs["UploadId"]
        upload = self.multipart.pop(upload_id)
        body = b"".join(upload["parts"][number] for number in sorted(upload["parts"]))
        self.objects[kwargs["Key"]] = (body, upload["metadata"])
        return {"ETag": '"complete"'}

    def abort_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
        self.multipart.pop(kwargs["UploadId"], None)
        self.aborted.append(kwargs["Key"])
        return {}

    def delete_object(self, **kwargs: Any) -> dict[str, Any]:
        self.objects.pop(kwargs["Key"], None)
        return {}


def make_storage(settings: Settings, backend: FakeCosBackend | None = None) -> tuple[CosStorage, FakeCosBackend]:
    backend = backend or FakeCosBackend()
    cos_settings = settings.cos.model_copy(update={"enabled": True})
    storage = CosStorage(cos_settings, backend=backend)
    return storage, backend


class FakeRepository:
    """Minimal repository implementing exactly what the pipeline calls."""

    def __init__(self) -> None:
        self.releases: list[StoredRelease] = []
        self.reviews: list[dict[str, Any]] = []
        self.staging: list[dict[str, Any]] = []
        self.jobs: dict[str, dict[str, Any]] = {}
        self.job_results: dict[str, dict[str, Any]] = {}
        self.state: dict[str, dict[str, Any]] = {}
        self.app_records: list[AppRecord] = []
        self.locks: set[str] = set()
        self.fail_publish_with: Exception | None = None

    # reads -----------------------------------------------------------
    def published_releases(self, app_id: str) -> list[StoredRelease]:
        return [release for release in self.releases if release.app_id == app_id]

    def find_release_by_sha(self, app_id: str, sha256: str) -> StoredRelease | None:
        for release in self.releases:
            if release.app_id == app_id and release.sha256 == sha256:
                return release
        return None

    # jobs ------------------------------------------------------------
    def start_job(self, job_id: str, run_id: str, app_id: str, trigger: str) -> None:
        self.jobs[job_id] = {"run_id": run_id, "app_id": app_id, "trigger": trigger}

    def finish_job(self, job_id: str, **values: Any) -> None:
        self.job_results[job_id] = values

    def record_success(self, app_id: str, *, next_check_at: datetime, published_version: str | None = None) -> None:
        self.state[app_id] = {"status": "success", "next_check_at": next_check_at, "version": published_version}

    def record_failure(self, app_id: str, *, next_check_at: datetime) -> None:
        self.state[app_id] = {"status": "failure", "next_check_at": next_check_at}

    # staging ---------------------------------------------------------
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
        row = {
            "staging_id": staging_id,
            "job_id": job_id,
            "app_id": app_id,
            "object_key": object_key,
            "sha256": sha256,
            "size_bytes": size,
            "state": "pending",
            "created_at": datetime.now(UTC),
        }
        self.staging.append(row)

    def mark_staging(self, staging_id: str, state: str, error_message: str | None = None) -> None:
        for row in self.staging:
            if row["staging_id"] == staging_id:
                row["state"] = state
                row["error_message"] = error_message

    def staging_state(self, object_key: str) -> str | None:
        for row in self.staging:
            if row["object_key"] == object_key:
                return row["state"]
        return None

    # publishing ------------------------------------------------------
    def publish(
        self,
        *,
        job_id: str,
        app_id: str,
        releases: list[PublishInput],
        actor: str,
        next_check_at: datetime,
        last_version: str | None = None,
    ) -> list[int]:
        if self.fail_publish_with is not None:
            raise self.fail_publish_with
        ids: list[int] = []
        for item in releases:
            existing = next(
                (
                    release
                    for release in self.releases
                    if release.app_id == app_id
                    and release.package_format is item.package_format
                    and release.arch is item.arch
                    and release.version == item.version
                ),
                None,
            )
            if existing is not None:
                if existing.sha256 != item.sha256:
                    raise ReleaseConflict(
                        "same version with a different hash",
                        existing_sha256=existing.sha256,
                        new_sha256=item.sha256,
                    )
                ids.append(existing.release_id)
                continue
            release_id = len(self.releases) + 1
            self.releases.append(
                StoredRelease(
                    release_id=release_id,
                    app_id=app_id,
                    version=item.version,
                    package_version=item.package_version,
                    package_name=item.package_name,
                    package_format=item.package_format,
                    arch=item.arch,
                    sha256=item.sha256,
                    filename=item.filename,
                    size=item.size,
                    distribution=item.distribution,
                    object_key=item.object_key,
                    object_url=item.object_url,
                    upstream_url=item.upstream_url,
                    source_name=item.source_name,
                    published_at=datetime.now(UTC),
                    metadata=dict(item.metadata),
                )
            )
            ids.append(release_id)
        for item in releases:
            if item.staging_id:
                self.mark_staging(item.staging_id, "committed")
        self.state[app_id] = {
            "status": "success",
            "next_check_at": next_check_at,
            "version": last_version,
        }
        return ids

    # reviews ---------------------------------------------------------
    def create_review(self, **values: Any) -> bool:
        self.reviews.append(values)
        return True

    # cleanup ---------------------------------------------------------
    def stale_staging(self, *, ttl_hours: int, limit: int = 200) -> list[StagingRecord]:
        return [
            StagingRecord(
                staging_id=row["staging_id"],
                job_id=row["job_id"],
                app_id=row["app_id"],
                object_key=row["object_key"],
                sha256=row["sha256"],
                size=row["size_bytes"],
                state=row["state"],
                created_at=row["created_at"],
            )
            for row in self.staging
            if row["state"] in {"pending", "uploaded"}
        ][:limit]

    def object_key_is_published(self, object_key: str) -> bool:
        return any(release.object_key == object_key for release in self.releases)

    def insert_logs(self, entries: list[dict[str, Any]]) -> int:
        return len(entries)

    def pending_review_count(self, app_id: str | None = None) -> int:
        return len(self.reviews)

    # runner ----------------------------------------------------------
    def start_run(self, *args: Any, **kwargs: Any) -> None:
        self.run_started = kwargs or args

    def finish_run(self, *args: Any, **kwargs: Any) -> None:
        self.run_finished = kwargs or args

    def list_apps(self, **kwargs: Any) -> list[AppRecord]:
        app_ids = kwargs.get("app_ids")
        records = list(self.app_records)
        if app_ids:
            wanted = set(app_ids)
            records = [record for record in records if record.id in wanted]
        return records

    def claim_app(self, app_id: str, run_id: str, lease_seconds: int) -> bool:
        if app_id in self.locks:
            return False
        self.locks.add(app_id)
        return True

    def release_app(self, app_id: str, run_id: str | None = None) -> None:
        self.locks.discard(app_id)

    def ensure_state(self, app_id: str) -> None:
        self.state.setdefault(app_id, {"status": "new"})


class FailingScanner:
    async def scan(self, path: str) -> Any:
        from collector.errors import MalwareDetected

        raise MalwareDetected(f"test signature found in {path}")


def make_pipeline(
    settings: Settings,
    repository: FakeRepository,
    http: HttpClient,
    *,
    storage: CosStorage | None = None,
    scanner: object | None = None,
) -> CollectionPipeline:
    return CollectionPipeline(
        settings,
        repository,  # type: ignore[arg-type]
        http,
        storage or make_storage(settings)[0],
        PackageInspector(settings.tools),
        scanner or MalwareScanner(settings.security),  # type: ignore[arg-type]
        IntegrityVerifier(settings.security, settings.tools),
    )


def published_release(
    *,
    app_id: str = "sample-app",
    version: str = "1.2.3",
    package_version: str = "1.2.3-1",
    sha256: str = "0" * 64,
    arch: TargetArch = TargetArch.X86_64,
    package_format: PackageFormat = PackageFormat.DEB,
    object_key: str | None = "linuxhub/packages/sample-app/1.2.3/deb/x86_64/deadbeef/sample.deb",
    source_host: str = "testserver",
    release_id: int = 1,
) -> StoredRelease:
    return StoredRelease(
        release_id=release_id,
        app_id=app_id,
        version=version,
        package_version=package_version,
        package_name="sample-app",
        package_format=package_format,
        arch=arch,
        sha256=sha256,
        filename="sample-app.deb",
        size=1024,
        distribution=DistributionMode.UPSTREAM,
        object_key=object_key,
        object_url=None,
        upstream_url="https://testserver/sample-app_1.2.3-1_amd64.deb",
        source_name="direct",
        published_at=datetime.now(UTC),
        metadata={"source_host": source_host},
    )


AsyncHandler = Callable[[httpx.Request], Awaitable[httpx.Response]]
