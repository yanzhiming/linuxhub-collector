"""Secret redaction for logs, reports and CLI output."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

REDACTED = "***"

_SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|"
    r"credential|signature|session[_-]?key|private[_-]?key|authorization|cookie)"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)((?:^|[?&\s])(?:token|access_token|api[_-]?key|apikey|key|secret|password|passwd|"
    r"signature|sig|auth|credential|x-amz-signature|x-amz-credential|x-amz-security-token)=)"
    r"[^&\s\"']+"
)
_USERINFO_RE = re.compile(r"(?i)\b(https?://)[^/\s:@]+:[^/\s@]+@")
_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization\s*[:=]\s*)(bearer|basic|token)?\s*[^\s,;\"']+")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")


class Redactor:
    """Redacts registered secret values and common credential patterns."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._secrets = tuple(sorted({s for s in secrets if s and len(s) >= 4}, key=len, reverse=True))

    def add_secret(self, secret: str | None) -> None:
        if secret and len(secret) >= 4 and secret not in self._secrets:
            self._secrets = (secret, *self._secrets)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        redacted = text
        for secret in self._secrets:
            redacted = redacted.replace(secret, REDACTED)
        redacted = _USERINFO_RE.sub(rf"\1{REDACTED}@", redacted)
        redacted = _QUERY_SECRET_RE.sub(rf"\1{REDACTED}", redacted)
        redacted = _AUTH_HEADER_RE.sub(rf"\1{REDACTED}", redacted)
        redacted = _BEARER_RE.sub(f"Bearer {REDACTED}", redacted)
        return redacted

    def redact_mapping(self, value: Any) -> Any:
        if isinstance(value, Mapping):
            result: dict[str, Any] = {}
            for key, item in value.items():
                key_text = str(key)
                if _SECRET_KEY_RE.search(key_text):
                    result[key_text] = REDACTED
                else:
                    result[key_text] = self.redact_mapping(item)
            return result
        if isinstance(value, (list, tuple, set)):
            return [self.redact_mapping(item) for item in value]
        if isinstance(value, str):
            return self.redact_text(value)
        return value


_default_redactor = Redactor()


def configure_redactor(secrets: Iterable[str]) -> Redactor:
    global _default_redactor
    _default_redactor = Redactor(secrets)
    return _default_redactor


def get_redactor() -> Redactor:
    return _default_redactor


def redact(value: str) -> str:
    return _default_redactor.redact_text(value)
