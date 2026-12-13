"""DEB metadata extraction through dpkg-deb (no installation, no execution)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from collector.errors import PackageFormatError, PackageToolMissing
from collector.models import PackageFormat, PackageMetadata
from collector.settings import ToolSettings
from collector.util.arch import normalize_arch
from collector.util.deb822 import parse_deb822

_INSPECT_TIMEOUT_SECONDS = 120


async def _run_tool(command: list[str], *, timeout: int = _INSPECT_TIMEOUT_SECONDS) -> tuple[int, str, str]:
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise PackageToolMissing(f"required tool {command[0]!r} is not installed") from exc
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except TimeoutError as exc:
        process.kill()
        await process.wait()
        raise PackageFormatError(f"{command[0]} timed out while inspecting the package") from exc
    return (
        process.returncode or 0,
        stdout.decode("utf-8", errors="replace"),
        stderr.decode("utf-8", errors="replace"),
    )


class DebInspector:
    def __init__(self, tools: ToolSettings) -> None:
        self._binary = tools.dpkg_deb_bin

    async def _fields(self, path: Path) -> dict[str, str]:
        code, stdout, stderr = await _run_tool([self._binary, "--field", str(path)])
        if code != 0:
            raise PackageFormatError(
                f"dpkg-deb could not read {path.name}: {stderr.strip() or 'unknown error'}"
            )
        stanzas = parse_deb822(stdout)
        if not stanzas:
            raise PackageFormatError(f"dpkg-deb returned empty control metadata for {path.name}")
        return stanzas[0]

    async def inspect(self, path: Path) -> PackageMetadata:
        fields = await self._fields(path)
        name = fields.get("Package", "").strip()
        version = fields.get("Version", "").strip()
        raw_arch = fields.get("Architecture", "").strip()
        if not name or not version or not raw_arch:
            raise PackageFormatError(
                f"DEB package {path.name} is missing Package/Version/Architecture metadata"
            )
        arch = normalize_arch(raw_arch)
        if arch is None:
            raise PackageFormatError(
                f"DEB package {path.name} uses unsupported architecture {raw_arch!r}"
            )

        def _split(field: str) -> tuple[str, ...]:
            value = fields.get(field, "").strip()
            if not value:
                return ()
            return tuple(part.strip() for part in value.replace("\n", ", ").split(",") if part.strip())

        installed_size = fields.get("Installed-Size", "").strip()
        return PackageMetadata(
            package_format=PackageFormat.DEB,
            name=name,
            version=version,
            arch=arch,
            raw_arch=raw_arch,
            epoch=0,
            release=None,
            depends=_split("Pre-Depends") + _split("Depends"),
            provides=_split("Provides"),
            conflicts=_split("Conflicts"),
            maintainer=fields.get("Maintainer"),
            description=fields.get("Description"),
            license=fields.get("License"),
            installed_size=int(installed_size) * 1024 if installed_size.isdigit() else None,
            raw=fields,
        )
