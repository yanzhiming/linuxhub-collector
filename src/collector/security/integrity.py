"""Hash and signature verification for downloaded installers."""

from __future__ import annotations

import asyncio
import shutil

from collector.errors import IntegrityError, SignatureError
from collector.models import DownloadedFile
from collector.settings import SecuritySettings, ToolSettings
from collector.util.hashing import normalize_hex


class IntegrityVerifier:
    def __init__(self, security: SecuritySettings, tools: ToolSettings) -> None:
        self._security = security
        self._rpm_bin = tools.rpm_bin

    def verify_sha256(self, download: DownloadedFile, expected: str | None, *, label: str = "upstream") -> None:
        if not expected:
            return
        expected_value = normalize_hex(expected.split(":", 1)[-1])
        if download.sha256 != expected_value:
            raise IntegrityError(
                f"SHA256 mismatch against {label} checksum for {download.path.name}: "
                f"expected {expected_value}, downloaded {download.sha256}"
            )

    def verify_sha512(self, download: DownloadedFile, expected: str | None) -> None:
        if not expected:
            return
        from collector.util.hashing import sha512_file

        actual = sha512_file(download.path)
        if actual != normalize_hex(expected):
            raise IntegrityError(
                f"SHA512 mismatch against upstream checksum for {download.path.name}"
            )

    async def verify_rpm_signature(self, download: DownloadedFile, *, required: bool) -> None:
        if not required:
            return
        if shutil.which(self._rpm_bin) is None:
            raise SignatureError(f"rpm binary {self._rpm_bin!r} is required for signature verification")
        try:
            process = await asyncio.create_subprocess_exec(
                self._rpm_bin,
                "-K",
                str(download.path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise SignatureError(f"rpm binary {self._rpm_bin!r} is not available") from exc
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=120)
        except TimeoutError as exc:
            process.kill()
            await process.wait()
            raise SignatureError("rpm signature verification timed out") from exc
        if process.returncode != 0:
            output = (stdout + stderr).decode("utf-8", errors="replace").strip()
            raise SignatureError(
                f"RPM signature verification failed for {download.path.name}: "
                f"{output.splitlines()[-1] if output else 'unknown error'}"
            )
