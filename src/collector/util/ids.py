"""ULID-style identifiers for run_id / job_id (26 chars, sortable, no deps)."""

from __future__ import annotations

import secrets
import time

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def _encode(value: int, length: int) -> str:
    chars = ["0"] * length
    for index in range(length - 1, -1, -1):
        chars[index] = _CROCKFORD[value & 0x1F]
        value >>= 5
    return "".join(chars)


def new_ulid() -> str:
    timestamp_ms = int(time.time() * 1000) & ((1 << 48) - 1)
    randomness = int.from_bytes(secrets.token_bytes(10), "big")
    return _encode(timestamp_ms, 10) + _encode(randomness, 16)


def new_run_id() -> str:
    return new_ulid()


def new_job_id() -> str:
    return new_ulid()


def new_review_id() -> str:
    return new_ulid()


def new_staging_id() -> str:
    return new_ulid()
