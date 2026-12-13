"""MySQL persistence layer (reads the Server-owned schema, never DDL)."""

from collector.db.engine import create_db_engine
from collector.db.repository import (
    AppRecord,
    CollectorRepository,
    PublishInput,
    StagingRecord,
    StoredRelease,
)
from collector.db.schema import metadata

__all__ = [
    "AppRecord",
    "CollectorRepository",
    "PublishInput",
    "StagingRecord",
    "StoredRelease",
    "create_db_engine",
    "metadata",
]
