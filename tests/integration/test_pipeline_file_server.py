"""Integration: full pipeline over a real local HTTP server (no transport mocks)."""

from __future__ import annotations

import hashlib
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from collector.db.repository import AppRecord
from collector.http.client import HttpClient
from collector.http.security import DomainAllowlist, UrlGuard
from collector.models import JobStatus
from tests.support import (
    DEB_FIXTURE,
    DPKG_AVAILABLE,
    FakeRepository,
    build_app,
    build_settings,
    make_pipeline,
    make_storage,
    mirror_app,
)

pytestmark = pytest.mark.skipif(
    not DPKG_AVAILABLE, reason="dpkg-deb is required for DEB pipeline tests"
)

DEB_BYTES = DEB_FIXTURE.read_bytes()
PATH = "/sample-app_1.2.3-1_amd64.deb"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib API
        if self.path != PATH:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.debian.binary-package")
        self.send_header("Content-Length", str(len(DEB_BYTES)))
        self.end_headers()
        self.wfile.write(DEB_BYTES)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib API
        return


@contextmanager
def package_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _client(settings) -> HttpClient:
    guard = UrlGuard(
        DomainAllowlist(settings.http.domain_allowlist),
        allow_http=True,
        allow_private_networks=True,
    )
    return HttpClient(settings.http, guard)


def _record() -> AppRecord:
    return AppRecord(
        id="sample-app",
        name="示例应用",
        rule_path="config/apps/sample-app.yaml",
        check_interval_seconds=3600,
        enabled=True,
    )


async def test_pipeline_publishes_over_real_http(tmp_path: Path) -> None:
    with package_server() as base:
        settings = build_settings(work_dir=tmp_path)
        app = mirror_app(
            sources=[
                {
                    "name": "direct",
                    "kind": "direct",
                    "url": base + PATH,
                    "format": "deb",
                    "arch": "x86_64",
                    "match": {"version_from_filename": r"sample-app_([0-9.]+)-1_amd64\.deb$"},
                }
            ]
        )
        repo = FakeRepository()
        storage, backend = make_storage(settings)
        http = _client(settings)
        pipeline = make_pipeline(settings, repo, http, storage=storage)
        try:
            outcome = await pipeline.run_app(app, _record(), run_id="integration-run", trigger="test")
        finally:
            await http.aclose()

    assert outcome.status is JobStatus.SUCCESS
    assert outcome.published_count == 1
    assert len(repo.releases) == 1
    release = repo.releases[0]
    assert release.sha256 == hashlib.sha256(DEB_BYTES).hexdigest()
    assert release.object_key and release.object_key in backend.objects
    assert repo.staging[0]["state"] == "committed"


async def test_pipeline_reports_download_failure_without_publishing(tmp_path: Path) -> None:
    with package_server() as base:
        settings = build_settings(work_dir=tmp_path)
        app = build_app(
            sources=[
                {
                    "name": "direct",
                    "kind": "direct",
                    "url": base + "/missing-sample-app_3.0.0-1_amd64.deb",
                    "format": "deb",
                    "arch": "x86_64",
                }
            ]
        )
        repo = FakeRepository()
        storage, backend = make_storage(settings)
        http = _client(settings)
        pipeline = make_pipeline(settings, repo, http, storage=storage)
        try:
            outcome = await pipeline.run_app(
                app, _record(), run_id="integration-run-2", trigger="test"
            )
        finally:
            await http.aclose()

    assert outcome.status is JobStatus.FAILED
    assert repo.releases == []
    assert backend.objects == {}
