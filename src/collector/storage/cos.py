"""Tencent Cloud COS storage: multipart upload, existence checks, dedupe."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from qcloud_cos import CosConfig, CosS3Client
from qcloud_cos.cos_exception import CosClientError, CosServiceError

from collector.errors import StorageError
from collector.models import PackageFormat
from collector.settings import CosSettings

LOGGER = logging.getLogger(__name__)

_UNIT_SEPARATOR = "_"
_SAFE_KEY_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+~")
_CONTENT_TYPES = {
    PackageFormat.DEB: "application/vnd.debian.binary-package",
    PackageFormat.RPM: "application/x-rpm",
}


def safe_key_component(value: str, *, max_length: int = 80) -> str:
    cleaned = "".join(char if char in _SAFE_KEY_CHARS else _UNIT_SEPARATOR for char in value.strip())
    cleaned = cleaned.strip(" .") or _UNIT_SEPARATOR
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    if cleaned in {".", ".."}:
        cleaned = _UNIT_SEPARATOR
    return cleaned


@dataclass(frozen=True, slots=True)
class ObjectInfo:
    key: str
    size: int
    etag: str | None
    metadata: dict[str, str]


@dataclass(frozen=True, slots=True)
class UploadOutcome:
    key: str
    size: int
    skipped: bool
    info: ObjectInfo


class CosBackend(Protocol):
    def head_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def create_multipart_upload(self, **kwargs: Any) -> dict[str, Any]: ...

    def upload_part(self, **kwargs: Any) -> dict[str, Any]: ...

    def complete_multipart_upload(self, **kwargs: Any) -> dict[str, Any]: ...

    def abort_multipart_upload(self, **kwargs: Any) -> dict[str, Any]: ...

    def delete_object(self, **kwargs: Any) -> dict[str, Any]: ...


class QcloudCosBackend:
    def __init__(self, settings: CosSettings) -> None:
        config = CosConfig(
            Region=settings.region,
            SecretId=settings.secret_id.get_secret_value(),
            SecretKey=settings.secret_key.get_secret_value(),
            Scheme="https",
            Endpoint=settings.endpoint,
            Timeout=60,
        )
        self._client = CosS3Client(config, retry=2)

    def head_object(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.head_object(**kwargs)

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.put_object(**kwargs)

    def create_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.create_multipart_upload(**kwargs)

    def upload_part(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.upload_part(**kwargs)

    def complete_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.complete_multipart_upload(**kwargs)

    def abort_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.abort_multipart_upload(**kwargs)

    def delete_object(self, **kwargs: Any) -> dict[str, Any]:
        return self._client.delete_object(**kwargs)


class CosStorage:
    """Async facade around the synchronous COS SDK."""

    def __init__(
        self,
        settings: CosSettings,
        *,
        backend: CosBackend | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._settings = settings
        self._logger = logger or LOGGER
        self._backend = backend
        self._upload_semaphore = asyncio.Semaphore(settings.upload_concurrency)

    @property
    def enabled(self) -> bool:
        return self._settings.enabled

    @property
    def bucket(self) -> str:
        return self._settings.bucket

    def _ensure_backend(self) -> CosBackend:
        if self._backend is None:
            if not self._settings.enabled:
                raise StorageError("COS storage is disabled")
            self._settings.validate_ready()
            self._backend = QcloudCosBackend(self._settings)
        return self._backend

    def build_key(
        self,
        *,
        app_id: str,
        version: str,
        package_format: PackageFormat,
        arch: str,
        sha256: str,
        filename: str,
    ) -> str:
        prefix = self._settings.normalized_prefix
        parts = [
            prefix,
            safe_key_component(app_id),
            safe_key_component(version),
            package_format.value,
            safe_key_component(arch, max_length=24),
            sha256[:16],
            safe_key_component(filename, max_length=180),
        ]
        return "/".join(part for part in parts if part)

    def object_url(self, key: str) -> str:
        if self._settings.endpoint:
            return f"https://{self._settings.endpoint.rstrip('/')}/{key}"
        return f"https://{self.bucket}.cos.{self._settings.region}.myqcloud.com/{key}"

    # ------------------------------------------------------------------
    # Low-level operations
    # ------------------------------------------------------------------

    async def _call(self, operation: str, **kwargs: Any) -> dict[str, Any]:
        backend = self._ensure_backend()
        function = getattr(backend, operation)
        attempts = self._settings.max_retries + 1
        last_error: Exception | None = None
        for attempt in range(attempts):
            try:
                return await asyncio.to_thread(function, **kwargs)
            except CosServiceError as exc:
                status = exc.get_status_code()
                if status is not None and 500 <= status < 600 and attempt + 1 < attempts:
                    last_error = exc
                    await asyncio.sleep(self._backoff(attempt))
                    continue
                raise StorageError(
                    f"COS {operation} failed (HTTP {status}): {exc.get_error_code() or exc}"
                ) from exc
            except CosClientError as exc:
                last_error = exc
                if attempt + 1 >= attempts:
                    break
                await asyncio.sleep(self._backoff(attempt))
        raise StorageError(f"COS {operation} failed after {attempts} attempts: {last_error}") from last_error

    def _backoff(self, attempt: int) -> float:
        return min(2.0**attempt, 15.0)

    async def head_object(self, key: str) -> ObjectInfo | None:
        try:
            response = await self._call("head_object", Bucket=self.bucket, Key=key)
        except StorageError as exc:
            cause = exc.__cause__
            if isinstance(cause, CosServiceError) and cause.get_status_code() == 404:
                return None
            raise
        metadata = {
            str(name).lower(): str(value)
            for name, value in (response.get("x-cos-meta-") or {}).items()
        }
        size = int(response.get("Content-Length") or response.get("content-length") or 0)
        return ObjectInfo(
            key=key,
            size=size,
            etag=response.get("ETag") or response.get("etag"),
            metadata=metadata,
        )

    async def delete_object(self, key: str) -> None:
        await self._call("delete_object", Bucket=self.bucket, Key=key)

    async def upload(
        self,
        path: Path,
        key: str,
        *,
        package_format: PackageFormat,
        metadata: dict[str, str],
    ) -> UploadOutcome:
        async with self._upload_semaphore:
            size = path.stat().st_size
            existing = await self.head_object(key)
            if existing is not None and existing.size == size and existing.metadata.get("sha256") == metadata.get("sha256"):
                return UploadOutcome(key=key, size=size, skipped=True, info=existing)
            if size >= self._settings.multipart_threshold_bytes:
                await self._multipart_upload(path, key, package_format, metadata)
            else:
                await self._single_upload(path, key, package_format, metadata)
            verified = await self.head_object(key)
            if verified is None:
                raise StorageError(f"COS object {key} is missing immediately after upload")
            if verified.size != size:
                raise StorageError(
                    f"COS object {key} has {verified.size} bytes but the local file has {size}"
                )
            expected_sha = metadata.get("sha256")
            if expected_sha and verified.metadata.get("sha256") not in {None, expected_sha}:
                raise StorageError(
                    f"COS object {key} metadata sha256 does not match the uploaded file"
                )
            return UploadOutcome(key=key, size=size, skipped=False, info=verified)

    async def _single_upload(
        self,
        path: Path,
        key: str,
        package_format: PackageFormat,
        metadata: dict[str, str],
    ) -> None:
        body = await asyncio.to_thread(path.read_bytes)
        await self._call(
            "put_object",
            Bucket=self.bucket,
            Key=key,
            Body=body,
            Metadata=metadata,
            ContentType=_CONTENT_TYPES[package_format],
            ACL=self._settings.object_acl,
        )

    async def _multipart_upload(
        self,
        path: Path,
        key: str,
        package_format: PackageFormat,
        metadata: dict[str, str],
    ) -> None:
        created = await self._call(
            "create_multipart_upload",
            Bucket=self.bucket,
            Key=key,
            Metadata=metadata,
            ContentType=_CONTENT_TYPES[package_format],
            ACL=self._settings.object_acl,
        )
        upload_id = created.get("UploadId")
        if not upload_id:
            raise StorageError(f"COS did not return an UploadId for {key}")
        parts: list[dict[str, Any]] = []
        try:
            part_number = 1
            with path.open("rb") as handle:
                while chunk := handle.read(self._settings.part_size_bytes):
                    response = await self._call(
                        "upload_part",
                        Bucket=self.bucket,
                        Key=key,
                        PartNumber=part_number,
                        UploadId=upload_id,
                        Body=chunk,
                    )
                    parts.append({"PartNumber": part_number, "ETag": response.get("ETag")})
                    part_number += 1
            await self._call(
                "complete_multipart_upload",
                Bucket=self.bucket,
                Key=key,
                UploadId=upload_id,
                MultipartUpload={"Part": parts},
            )
        except BaseException:
            try:
                await self._call(
                    "abort_multipart_upload", Bucket=self.bucket, Key=key, UploadId=upload_id
                )
            except Exception:  # pragma: no cover - best-effort cleanup
                self._logger.warning("failed to abort multipart upload for %s", key)
            raise


async def wait_for_object(
    storage: CosStorage, key: str, *, expected_sha256: str, attempts: int = 3
) -> ObjectInfo:
    """Head with a small retry window; COS is strongly consistent but builds retry anyway."""
    last: ObjectInfo | None = None
    for attempt in range(attempts):
        last = await storage.head_object(key)
        if last is not None and last.metadata.get("sha256") == expected_sha256:
            return last
        if attempt + 1 < attempts:
            await asyncio.sleep(1.0 + attempt)
    raise StorageError(f"COS object {key} could not be verified after upload")
