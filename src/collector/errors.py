"""Domain errors shared by the collector."""

from __future__ import annotations

from typing import Any


class CollectorError(Exception):
    """Base class for all collector errors."""

    code = "collector_error"
    retryable = False

    def __init__(self, message: str, **context: Any) -> None:
        super().__init__(message)
        self.message = message
        self.context = context

    def __str__(self) -> str:
        return self.message


class ConfigError(CollectorError):
    code = "config_error"


class RulesetError(CollectorError):
    """Raised when the YAML ruleset as a whole is inconsistent."""

    code = "ruleset_error"


class SettingsError(CollectorError):
    code = "settings_error"


class SourceError(CollectorError):
    """A collection source failed. Retryable errors may be retried later."""

    code = "source_error"


class SourceUnavailable(SourceError):
    code = "source_unavailable"
    retryable = True


class NetworkError(CollectorError):
    code = "network_error"
    retryable = True


class HttpStatusError(NetworkError):
    """Unexpected HTTP status returned by an upstream endpoint."""

    code = "http_status_error"

    def __init__(self, *, status: int, url: str, body_snippet: str = "") -> None:
        super().__init__(f"upstream returned HTTP {status} for {url}")
        self.status = status
        self.url = url
        self.body_snippet = body_snippet


class BlockedURL(CollectorError):
    """URL violates the domain allowlist / SSRF protections."""

    code = "blocked_url"


class DownloadError(CollectorError):
    code = "download_error"


class DownloadTooLarge(DownloadError):
    code = "download_too_large"


class PackageError(CollectorError):
    code = "package_error"


class PackageToolMissing(PackageError):
    code = "package_tool_missing"


class PackageFormatError(PackageError):
    code = "package_invalid"


class IntegrityError(CollectorError):
    code = "integrity_error"


class SignatureError(IntegrityError):
    code = "signature_invalid"


class ScanError(CollectorError):
    code = "scan_error"


class MalwareDetected(ScanError):
    code = "malware_detected"


class StorageError(CollectorError):
    code = "storage_error"
    retryable = True


class DatabaseError(CollectorError):
    code = "database_error"
    retryable = True


class ReleaseConflict(DatabaseError):
    """A release row cannot be replaced without human review."""

    code = "release_conflict"

    def __init__(self, message: str, *, existing_sha256: str, new_sha256: str) -> None:
        super().__init__(message)
        self.existing_sha256 = existing_sha256
        self.new_sha256 = new_sha256


class TaskLocked(CollectorError):
    code = "task_locked"


class AuthorizationError(CollectorError):
    code = "unauthorized_redistribution"


class ReviewRequired(CollectorError):
    """An anomaly that must not be auto-published."""

    code = "review_required"

    def __init__(self, message: str, *, reason: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message, reason=reason)
        self.reason = reason
        self.details = details or {}
