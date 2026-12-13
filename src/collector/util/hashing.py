"""Streaming-friendly hashing helpers."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Final

_CHUNK_SIZE: Final = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha512_bytes(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def _digest_file(path: Path, algorithm: str) -> str:
    digest = hashlib.new(algorithm)
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    return _digest_file(path, "sha256")


def sha512_file(path: Path) -> str:
    return _digest_file(path, "sha512")


def normalize_hex(value: str) -> str:
    return "".join(value.split()).lower()
