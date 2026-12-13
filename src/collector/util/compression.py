"""Bounded decompression for repository metadata."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
from typing import Final

from collector.errors import SourceError

_MAX_DECOMPRESSED_BYTES: Final = 256 * 1024 * 1024
_CHUNK: Final = 256 * 1024


def _read_bounded(stream: object, limit: int) -> bytes:
    chunks = bytearray()
    while True:
        chunk = stream.read(_CHUNK)  # type: ignore[attr-defined]
        if not chunk:
            return bytes(chunks)
        chunks.extend(chunk)
        if len(chunks) > limit:
            raise SourceError(f"decompressed repository metadata exceeds {limit} bytes")


def decompress_bytes(data: bytes, suffix: str, *, max_bytes: int = _MAX_DECOMPRESSED_BYTES) -> bytes:
    lower = suffix.lower()
    try:
        if lower in ("", ".plain"):
            return data
        if lower in (".gz", ".gzip"):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                return _read_bounded(stream, max_bytes)
        if lower in (".xz", ".lzma"):
            with lzma.LZMAFile(io.BytesIO(data)) as stream:
                return _read_bounded(stream, max_bytes)
        if lower in (".bz2", ".bzip2"):
            with bz2.BZ2File(io.BytesIO(data)) as stream:
                return _read_bounded(stream, max_bytes)
    except (OSError, EOFError, lzma.LZMAError) as exc:
        raise SourceError(f"cannot decompress repository index ({suffix}): {exc}") from exc
    raise SourceError(f"unsupported repository compression {suffix!r}; supported: gz, xz, bz2")
