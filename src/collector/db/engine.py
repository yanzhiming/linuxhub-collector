"""MySQL engine construction with mandatory TLS support."""

from __future__ import annotations

import ssl

from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import URL

from collector.settings import MySQLSettings


def build_ssl_context(settings: MySQLSettings) -> ssl.SSLContext | None:
    if not settings.tls:
        return None
    context = ssl.create_default_context(cafile=str(settings.ssl_ca) if settings.ssl_ca else None)
    context.check_hostname = settings.ssl_verify_identity
    if not settings.ssl_verify_cert:
        context.verify_mode = ssl.CERT_NONE
        context.check_hostname = False
    return context


def create_db_engine(settings: MySQLSettings) -> Engine:
    url = URL.create(
        "mysql+pymysql",
        username=settings.user,
        password=settings.password.get_secret_value(),
        host=settings.host,
        port=settings.port,
        database=settings.database,
        query={"charset": "utf8mb4"},
    )
    connect_args: dict[str, object] = {
        "connect_timeout": settings.connect_timeout_seconds,
        "read_timeout": settings.read_timeout_seconds,
        "write_timeout": settings.write_timeout_seconds,
        "charset": "utf8mb4",
        "autocommit": False,
    }
    ssl_context = build_ssl_context(settings)
    if ssl_context is not None:
        connect_args["ssl"] = ssl_context
    return create_engine(
        url,
        pool_size=settings.pool_size,
        max_overflow=settings.max_overflow,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args=connect_args,
    )
