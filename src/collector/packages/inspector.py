"""Package inspection facade: real type check + native metadata extraction."""

from __future__ import annotations

from pathlib import Path

from collector.models import PackageFormat, PackageMetadata
from collector.packages.deb import DebInspector
from collector.packages.filetype import DetectedFileType, detect_file_type, validate_installer
from collector.packages.rpm import RpmInspector
from collector.settings import ToolSettings
from collector.util.arch import SUPPORTED_ARCHES


class PackageInspector:
    def __init__(self, tools: ToolSettings) -> None:
        self._deb = DebInspector(tools)
        self._rpm = RpmInspector(tools)

    @staticmethod
    def detect_format(path: Path) -> PackageFormat | None:
        detected = detect_file_type(path)
        if detected is DetectedFileType.DEB:
            return PackageFormat.DEB
        if detected is DetectedFileType.RPM:
            return PackageFormat.RPM
        return None

    @staticmethod
    def supports_arch(arch: object) -> bool:
        return arch in SUPPORTED_ARCHES

    async def inspect(self, path: Path, expected_format: PackageFormat) -> PackageMetadata:
        validate_installer(path, expected_format)
        if expected_format is PackageFormat.DEB:
            return await self._deb.inspect(path)
        return await self._rpm.inspect(path)
