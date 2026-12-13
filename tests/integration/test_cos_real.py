"""Integration: real Tencent Cloud COS upload (opt-in credentials).

Set ``LINUXHUB_TEST_COS_SECRET_ID``, ``LINUXHUB_TEST_COS_SECRET_KEY``,
``LINUXHUB_TEST_COS_BUCKET`` and optionally ``LINUXHUB_TEST_COS_REGION`` /
``LINUXHUB_TEST_COS_ENDPOINT``.  The test uploads one throwaway object and
deletes it again.
"""

from __future__ import annotations

import hashlib
import os
import secrets

import pytest

from collector.models import PackageFormat
from collector.settings import CosSettings
from collector.storage.cos import CosStorage

pytestmark = pytest.mark.cos

SECRET_ID = os.environ.get("LINUXHUB_TEST_COS_SECRET_ID")
SECRET_KEY = os.environ.get("LINUXHUB_TEST_COS_SECRET_KEY")
BUCKET = os.environ.get("LINUXHUB_TEST_COS_BUCKET")
REGION = os.environ.get("LINUXHUB_TEST_COS_REGION", "ap-guangzhou")
ENDPOINT = os.environ.get("LINUXHUB_TEST_COS_ENDPOINT")

requires_cos = pytest.mark.skipif(
    not (SECRET_ID and SECRET_KEY and BUCKET), reason="COS test credentials are not set"
)


@requires_cos
async def test_real_multipart_upload_and_head(tmp_path) -> None:
    settings = CosSettings(
        enabled=True,
        secret_id=SECRET_ID or "",
        secret_key=SECRET_KEY or "",
        bucket=BUCKET or "",
        region=REGION,
        endpoint=ENDPOINT,
        prefix="linuxhub-ci",
        multipart_threshold_bytes=1024 * 1024,
        part_size_bytes=1024 * 1024,
        max_retries=1,
    )
    storage = CosStorage(settings)
    payload = secrets.token_bytes(int(2.5 * 1024 * 1024))
    path = tmp_path / "ci-package.deb"
    path.write_bytes(payload)
    sha256 = hashlib.sha256(payload).hexdigest()
    key = f"linuxhub-ci/{secrets.token_hex(8)}/ci-package.deb"
    try:
        outcome = await storage.upload(
            path,
            key,
            package_format=PackageFormat.DEB,
            metadata={"sha256": sha256, "size": str(len(payload))},
        )
        assert outcome.skipped is False
        assert outcome.size == len(payload)
        head = await storage.head_object(key)
        assert head is not None
        assert head.size == len(payload)
        assert head.metadata.get("sha256") == sha256

        duplicate = await storage.upload(
            path,
            key,
            package_format=PackageFormat.DEB,
            metadata={"sha256": sha256, "size": str(len(payload))},
        )
        assert duplicate.skipped is True
    finally:
        try:
            await storage.delete_object(key)
        except Exception:
            pass
