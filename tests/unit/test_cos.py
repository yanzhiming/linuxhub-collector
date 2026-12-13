"""COS storage: key layout, multipart upload, dedupe, abort and verification."""

from __future__ import annotations

from pathlib import Path

import pytest
from qcloud_cos.cos_exception import CosServiceError

from collector.errors import StorageError
from collector.models import PackageFormat
from collector.storage.cos import CosStorage, safe_key_component, wait_for_object
from tests.support import FakeCosBackend, build_settings


def _storage(settings, backend: FakeCosBackend) -> CosStorage:
    return CosStorage(settings.cos.model_copy(update={"enabled": True}), backend=backend)


def test_build_key_is_versioned_and_hash_scoped() -> None:
    settings = build_settings()
    storage = _storage(settings, FakeCosBackend())
    key = storage.build_key(
        app_id="sample-app",
        version="1.2.3",
        package_format=PackageFormat.DEB,
        arch="x86_64",
        sha256="abcdef0123456789" + "0" * 48,
        filename="sample-app_1.2.3-1_amd64.deb",
    )
    assert key == (
        "linuxhub/packages/sample-app/1.2.3/deb/x86_64/abcdef0123456789/"
        "sample-app_1.2.3-1_amd64.deb"
    )


def test_safe_key_component_neutralises_traversal() -> None:
    assert safe_key_component("../../etc/passwd") == "_.._etc_passwd"
    assert safe_key_component("..") == "_"
    assert safe_key_component("a b") == "a_b"


def test_object_url_uses_bucket_and_region() -> None:
    settings = build_settings()
    storage = _storage(settings, FakeCosBackend())
    assert storage.object_url("a/b.deb") == "https://test-bucket.cos.ap-guangzhou.myqcloud.com/a/b.deb"


async def test_single_upload_then_metadata_verification(tmp_path: Path) -> None:
    settings = build_settings()
    backend = FakeCosBackend()
    storage = _storage(settings, backend)
    path = tmp_path / "package.deb"
    path.write_bytes(b"deb-payload")
    key = "linuxhub/packages/sample-app/1.2.3/deb/x86_64/abc/package.deb"

    outcome = await storage.upload(
        path,
        key,
        package_format=PackageFormat.DEB,
        metadata={"sha256": "abc", "size": str(len(b"deb-payload"))},
    )
    assert outcome.skipped is False
    assert backend.objects[key][0] == b"deb-payload"
    assert backend.objects[key][1]["sha256"] == "abc"

    again = await storage.upload(
        path,
        key,
        package_format=PackageFormat.DEB,
        metadata={"sha256": "abc", "size": str(len(b"deb-payload"))},
    )
    assert again.skipped is True


async def test_multipart_upload_joins_parts(tmp_path: Path) -> None:
    settings = build_settings()
    backend = FakeCosBackend()
    storage = _storage(settings, backend)
    payload = b"0123456789" * 250_000
    path = tmp_path / "package.rpm"
    path.write_bytes(payload)
    key = "linuxhub/packages/sample-app/1.2.3/rpm/x86_64/abc/package.rpm"

    outcome = await storage.upload(
        path,
        key,
        package_format=PackageFormat.RPM,
        metadata={"sha256": "abc", "size": str(len(payload))},
    )
    assert outcome.skipped is False
    assert backend.objects[key][0] == payload
    assert backend.multipart == {}


async def test_multipart_failure_aborts_upload(tmp_path: Path) -> None:
    settings = build_settings()
    backend = FakeCosBackend()
    storage = _storage(settings, backend)

    def boom(**kwargs):
        raise CosServiceError("PUT", {"code": "InternalError"}, 500)

    backend.upload_part = boom  # type: ignore[method-assign]
    path = tmp_path / "package.rpm"
    path.write_bytes(b"x" * 4096)

    with pytest.raises(StorageError):
        await storage.upload(
            path,
            "linuxhub/packages/app/1/rpm/x86_64/abc/package.rpm",
            package_format=PackageFormat.RPM,
            metadata={"sha256": "abc"},
        )
    assert backend.aborted == ["linuxhub/packages/app/1/rpm/x86_64/abc/package.rpm"]


async def test_single_upload_failure_surfaces(tmp_path: Path) -> None:
    settings = build_settings()
    backend = FakeCosBackend()
    backend.fail_upload = True
    # Force the single-object path; multipart is covered separately.
    storage = CosStorage(
        settings.cos.model_copy(update={"enabled": True, "multipart_threshold_bytes": 10**9}),
        backend=backend,
    )
    path = tmp_path / "package.deb"
    path.write_bytes(b"payload")
    with pytest.raises(StorageError):
        await storage.upload(
            path,
            "linuxhub/packages/app/1/deb/x86_64/abc/package.deb",
            package_format=PackageFormat.DEB,
            metadata={"sha256": "abc"},
        )


async def test_head_object_returns_none_for_missing_key() -> None:
    settings = build_settings()
    storage = _storage(settings, FakeCosBackend())
    assert await storage.head_object("missing/key") is None


async def test_wait_for_object_verifies_sha_metadata(tmp_path: Path) -> None:
    settings = build_settings()
    backend = FakeCosBackend()
    storage = _storage(settings, backend)
    key = "linuxhub/packages/app/1/deb/x86_64/abc/package.deb"
    backend.objects[key] = (b"data", {"sha256": "abc"})
    info = await wait_for_object(storage, key, expected_sha256="abc", attempts=1)
    assert info.size == 4

    with pytest.raises(StorageError):
        await wait_for_object(storage, key, expected_sha256="different", attempts=1)
