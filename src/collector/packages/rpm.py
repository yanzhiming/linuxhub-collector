"""RPM metadata extraction through rpm/librpm (query only, never install)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from collector.errors import PackageFormatError, PackageToolMissing
from collector.models import PackageFormat, PackageMetadata
from collector.settings import ToolSettings
from collector.util.arch import normalize_arch

_TIMEOUT_SECONDS = 120
_UNIT = "\x1f"
_RECORD = "\x1e"
_META_FORMAT = _UNIT.join(
    [
        "%{NAME}",
        "%{EPOCH}",
        "%{VERSION}",
        "%{RELEASE}",
        "%{ARCH}",
        "%{LICENSE}",
        "%{SIZE}",
        "%{PACKAGER}",
        "%{SUMMARY}",
    ]
)
_REQUIRES_FORMAT = (
    f"[%{{REQUIRENAME}}{_UNIT}%{{REQUIREFLAGS:depflags}}{_UNIT}%{{REQUIREVERSION}}{_RECORD}]"
)
_PROVIDES_FORMAT = (
    f"[%{{PROVIDENAME}}{_UNIT}%{{PROVIDEFLAGS:depflags}}{_UNIT}%{{PROVIDEVERSION}}{_RECORD}]"
)
_CONFLICTS_FORMAT = (
    f"[%{{CONFLICTNAME}}{_UNIT}%{{CONFLICTFLAGS:depflags}}{_UNIT}%{{CONFLICTVERSION}}{_RECORD}]"
)


async def _run(command: list[str], *, timeout: int = _TIMEOUT_SECONDS) -> str:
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
    if process.returncode != 0:
        raise PackageFormatError(
            f"rpm could not read the package: {stderr.decode('utf-8', errors='replace').strip()}"
        )
    return stdout.decode("utf-8", errors="replace")


def _parse_dependencies(raw: str) -> tuple[str, ...]:
    dependencies: list[str] = []
    for record in raw.split(_RECORD):
        record = record.strip()
        if not record:
            continue
        parts = record.split(_UNIT)
        name = parts[0].strip() if parts else ""
        if not name or name == "(none)" or name.startswith("rpmlib("):
            continue
        flags = parts[1].strip() if len(parts) > 1 else ""
        version = parts[2].strip() if len(parts) > 2 else ""
        dependency = " ".join(part for part in (name, flags, version) if part)
        dependencies.append(dependency)
        if len(dependencies) >= 2000:
            break
    return tuple(dict.fromkeys(dependencies))


class RpmInspector:
    def __init__(self, tools: ToolSettings) -> None:
        self._binary = tools.rpm_bin

    async def _query(self, path: Path, query_format: str) -> str:
        return await _run([self._binary, "-qp", "--qf", query_format, str(path)])

    async def inspect(self, path: Path) -> PackageMetadata:
        raw_meta = await self._query(path, _META_FORMAT)
        fields = raw_meta.split(_UNIT)
        if len(fields) < 5:
            raise PackageFormatError(f"rpm returned incomplete metadata for {path.name}")
        name, raw_epoch, version, release, raw_arch = (field.strip() for field in fields[:5])
        if not name or not version or not raw_arch:
            raise PackageFormatError(
                f"RPM package {path.name} is missing name/version/architecture metadata"
            )
        arch = normalize_arch(raw_arch)
        if arch is None:
            raise PackageFormatError(
                f"RPM package {path.name} uses unsupported architecture {raw_arch!r}"
            )
        epoch = int(raw_epoch) if raw_epoch.isdigit() else 0
        license_name = fields[5].strip() if len(fields) > 5 and fields[5].strip() != "(none)" else None
        size_text = fields[6].strip() if len(fields) > 6 else ""
        maintainer = fields[7].strip() if len(fields) > 7 and fields[7].strip() != "(none)" else None
        summary = fields[8].strip() if len(fields) > 8 and fields[8].strip() != "(none)" else None

        requires = _parse_dependencies(await self._query(path, _REQUIRES_FORMAT))
        provides = _parse_dependencies(await self._query(path, _PROVIDES_FORMAT))
        conflicts = _parse_dependencies(await self._query(path, _CONFLICTS_FORMAT))

        return PackageMetadata(
            package_format=PackageFormat.RPM,
            name=name,
            version=version,
            arch=arch,
            raw_arch=raw_arch,
            epoch=epoch,
            release=release or None,
            depends=requires,
            provides=provides,
            conflicts=conflicts,
            maintainer=maintainer,
            description=summary,
            license=license_name,
            installed_size=int(size_text) if size_text.isdigit() else None,
            raw={
                "name": name,
                "epoch": raw_epoch,
                "version": version,
                "release": release,
                "arch": raw_arch,
                "license": license_name or "",
                "summary": summary or "",
            },
        )
