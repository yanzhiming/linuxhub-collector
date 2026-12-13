"""ClamAV malware scanning with fail-closed production semantics."""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass

from collector.errors import MalwareDetected, ScanError
from collector.settings import SecuritySettings


@dataclass(frozen=True, slots=True)
class ScanResult:
    clean: bool
    engine: str
    detail: str | None = None


class MalwareScanner:
    """Runs clamscan on the downloaded package before any upload."""

    def __init__(self, settings: SecuritySettings) -> None:
        self._settings = settings

    async def scan(self, path: str) -> ScanResult:
        binary = self._settings.clamav_bin
        if shutil.which(binary) is None:
            if self._settings.clamav_required:
                raise ScanError(
                    f"ClamAV binary {binary!r} is not available; refusing to publish unscanned packages"
                )
            return ScanResult(clean=True, engine="clamav", detail="skipped: clamscan unavailable")

        command = [binary, "--no-summary", "--stdout"]
        if self._settings.clamav_db_dir:
            command.append(f"--database={self._settings.clamav_db_dir}")
        command.append(str(path))
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise ScanError(f"ClamAV binary {binary!r} is not available") from exc
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(), timeout=self._settings.clamav_timeout_seconds
            )
        except TimeoutError as exc:
            process.kill()
            await process.wait()
            raise ScanError("ClamAV scan timed out") from exc

        output = (stdout + stderr).decode("utf-8", errors="replace")
        if process.returncode == 0:
            return ScanResult(clean=True, engine="clamav")
        if process.returncode == 1:
            detections = [
                line.strip()
                for line in output.splitlines()
                if line.strip().endswith("FOUND")
            ]
            detail = detections[-1] if detections else "malware signature detected"
            raise MalwareDetected(f"ClamAV detected malware in {path}: {detail}")
        raise ScanError(
            f"ClamAV failed with exit code {process.returncode}: "
            f"{output.strip().splitlines()[-1] if output.strip() else 'unknown error'}"
        )
