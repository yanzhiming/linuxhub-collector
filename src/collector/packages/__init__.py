"""DEB/RPM package inspection and file-type validation."""

from collector.packages.filetype import DetectedFileType, detect_file_type, validate_installer
from collector.packages.inspector import PackageInspector

__all__ = ["DetectedFileType", "PackageInspector", "detect_file_type", "validate_installer"]
