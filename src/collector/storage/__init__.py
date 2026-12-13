"""Object storage abstractions."""

from collector.storage.cos import (
    CosBackend,
    CosStorage,
    ObjectInfo,
    QcloudCosBackend,
    UploadOutcome,
    safe_key_component,
    wait_for_object,
)

__all__ = [
    "CosBackend",
    "CosStorage",
    "ObjectInfo",
    "QcloudCosBackend",
    "UploadOutcome",
    "safe_key_component",
    "wait_for_object",
]
