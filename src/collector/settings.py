"""Runtime settings loaded from environment variables (never from code).

Secrets are read from the environment only.  A local ``.env`` file is parsed
purely for developer convenience; existing process environment variables always
win, which keeps CI/cloud-build injection authoritative.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

from collector import __version__
from collector.errors import SettingsError
from collector.util.time import parse_duration

DEFAULT_DOMAIN_ALLOWLIST: tuple[str, ...] = (
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "gitlab.com",
    "dl.google.com",
)

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def load_env_file(path: Path) -> dict[str, str]:
    """Parse a dotenv-style file without overriding process environment."""
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key.removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        if key:
            values[key] = value
    return values


class _Env:
    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = values

    def get(self, name: str, default: str | None = None) -> str | None:
        value = self._values.get(name)
        return default if value is None or value == "" else value

    def get_str(self, name: str, default: str) -> str:
        return self.get(name, default) or default

    def get_bool(self, name: str, default: bool) -> bool:
        raw = self.get(name)
        if raw is None:
            return default
        lowered = raw.strip().lower()
        if lowered in _TRUE:
            return True
        if lowered in _FALSE:
            return False
        raise SettingsError(f"{name} must be a boolean (true/false), got {raw!r}")

    def get_int(self, name: str, default: int) -> int:
        raw = self.get(name)
        if raw is None:
            return default
        try:
            return int(raw)
        except ValueError as exc:
            raise SettingsError(f"{name} must be an integer, got {raw!r}") from exc

    def get_float(self, name: str, default: float) -> float:
        raw = self.get(name)
        if raw is None:
            return default
        try:
            return float(raw)
        except ValueError as exc:
            raise SettingsError(f"{name} must be a number, got {raw!r}") from exc

    def get_path(self, name: str, default: Path | None = None) -> Path | None:
        raw = self.get(name)
        return Path(raw) if raw else default

    def get_secret(self, name: str, default: str = "") -> SecretStr:
        return SecretStr(self.get(name, default) or default)

    def get_list(self, name: str, default: tuple[str, ...]) -> tuple[str, ...]:
        raw = self.get(name)
        if raw is None:
            return default
        return tuple(item.strip() for item in raw.split(",") if item.strip())


class HttpSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    timeout_seconds: float = Field(default=30.0, gt=0)
    download_timeout_seconds: float = Field(default=1800.0, gt=0)
    connect_timeout_seconds: float = Field(default=10.0, gt=0)
    max_redirects: int = Field(default=5, ge=0, le=10)
    max_api_bytes: int = Field(default=20 * 1024 * 1024, gt=0)
    max_html_bytes: int = Field(default=8 * 1024 * 1024, gt=0)
    max_repo_bytes: int = Field(default=128 * 1024 * 1024, gt=0)
    max_download_bytes: int = Field(default=2 * 1024 * 1024 * 1024, gt=0)
    retries: int = Field(default=3, ge=0, le=10)
    backoff_base_seconds: float = Field(default=1.0, gt=0)
    backoff_max_seconds: float = Field(default=30.0, gt=0)
    concurrency: int = Field(default=8, ge=1, le=64)
    download_concurrency: int = Field(default=3, ge=1, le=16)
    user_agent: str = f"LinuxHub-Collector/{__version__} (+https://linuxhub.example/collector)"
    allow_http: bool = False
    allow_private_networks: bool = False
    verify_tls: bool = True
    domain_allowlist: tuple[str, ...] = DEFAULT_DOMAIN_ALLOWLIST


class MySQLSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    host: str = "127.0.0.1"
    port: int = Field(default=3306, gt=0, lt=65536)
    user: str = "linuxhub"
    password: SecretStr = SecretStr("")
    database: str = "linuxhub"
    tls: bool = True
    ssl_ca: Path | None = None
    ssl_verify_cert: bool = True
    ssl_verify_identity: bool = True
    pool_size: int = Field(default=5, ge=1, le=32)
    max_overflow: int = Field(default=5, ge=0, le=32)
    connect_timeout_seconds: int = Field(default=10, gt=0, le=120)
    read_timeout_seconds: int = Field(default=60, gt=0, le=600)
    write_timeout_seconds: int = Field(default=60, gt=0, le=600)

    def masked_dsn(self) -> str:
        return f"mysql+pymysql://{self.user}@{self.host}:{self.port}/{self.database}"


class CosSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    secret_id: SecretStr = SecretStr("")
    secret_key: SecretStr = SecretStr("")
    region: str = "ap-guangzhou"
    bucket: str = ""
    prefix: str = "linuxhub/packages"
    endpoint: str | None = None
    multipart_threshold_bytes: int = Field(default=8 * 1024 * 1024, gt=0)
    part_size_bytes: int = Field(default=8 * 1024 * 1024, ge=1024 * 1024)
    upload_concurrency: int = Field(default=3, ge=1, le=16)
    max_retries: int = Field(default=3, ge=0, le=10)
    object_acl: str = "private"

    @property
    def normalized_prefix(self) -> str:
        return self.prefix.strip("/")

    def validate_ready(self) -> None:
        if not self.enabled:
            return
        if not self.bucket:
            raise SettingsError("LINUXHUB_COS_BUCKET is required when COS is enabled")
        if not self.secret_id.get_secret_value() or not self.secret_key.get_secret_value():
            raise SettingsError("LINUXHUB_COS_SECRET_ID / LINUXHUB_COS_SECRET_KEY are required")


class SecuritySettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    clamav_bin: str = "clamscan"
    clamav_required: bool = True
    clamav_timeout_seconds: int = Field(default=300, gt=0)
    clamav_db_dir: Path | None = None
    gpg_bin: str = "gpg"
    gpg_keyring: Path | None = None
    apt_require_signature: bool = False
    rpm_require_signature: bool = False
    verify_upstream_sha256: bool = True


class ToolSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    dpkg_deb_bin: str = "dpkg-deb"
    dpkg_bin: str = "dpkg"
    rpm_bin: str = "rpm"
    file_bin: str = "file"
    playwright_browsers_path: Path | None = None


class PolicySettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    default_check_interval: str = "6h"
    lock_lease_seconds: int = Field(default=1800, ge=60)
    due_batch_limit: int = Field(default=50, ge=1, le=1000)
    staging_ttl_hours: int = Field(default=72, ge=1)
    temp_cleanup_hours: int = Field(default=24, ge=1)
    review_domain_change: bool = True
    require_redistribution_evidence: bool = True
    max_candidates_per_source: int = Field(default=500, ge=1, le=5000)

    @model_validator(mode="after")
    def _validate_interval(self) -> PolicySettings:
        parse_duration(self.default_check_interval)
        return self


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    env: Literal["development", "staging", "production"] = "production"
    log_level: str = "INFO"
    log_format: Literal["json", "console"] = "json"
    config_dir: Path = Path("config")
    work_dir: Path = Path("/tmp/linuxhub-collector")
    http: HttpSettings = HttpSettings()
    mysql: MySQLSettings = MySQLSettings()
    cos: CosSettings = CosSettings()
    security: SecuritySettings = SecuritySettings()
    tools: ToolSettings = ToolSettings()
    policy: PolicySettings = PolicySettings()

    @property
    def apps_dir(self) -> Path:
        return self.config_dir / "apps"

    @property
    def playwright_browsers_path(self) -> Path | None:
        return self.tools.playwright_browsers_path

    def run_temp_dir(self, run_id: str) -> Path:
        return self.work_dir / "runs" / run_id

    def secret_values(self) -> tuple[str, ...]:
        values = [
            self.mysql.password.get_secret_value(),
            self.cos.secret_id.get_secret_value(),
            self.cos.secret_key.get_secret_value(),
            os.environ.get("LINUXHUB_GITHUB_TOKEN", ""),
            os.environ.get("LINUXHUB_GITLAB_TOKEN", ""),
        ]
        return tuple(value for value in values if value)

    @model_validator(mode="after")
    def _validate_production(self) -> Settings:
        if self.env == "production":
            if not self.mysql.tls:
                raise SettingsError("MySQL TLS is mandatory in production (LINUXHUB_MYSQL_TLS must be true)")
            if not self.mysql.ssl_verify_cert:
                raise SettingsError("MySQL TLS certificate verification must stay enabled in production")
            if not self.http.verify_tls:
                raise SettingsError("HTTP TLS verification must stay enabled in production")
            if self.http.allow_http:
                raise SettingsError("plain HTTP downloads are not allowed in production")
            if self.http.allow_private_networks:
                raise SettingsError("private network access is not allowed in production")
        parse_duration(self.policy.default_check_interval)
        return self

    @classmethod
    def from_env(
        cls,
        env_file: Path | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> Settings:
        process_env = dict(os.environ if environ is None else environ)
        file_values = load_env_file(env_file) if env_file else {}
        merged = {**file_values, **process_env}
        env = _Env(merged)

        policy = PolicySettings(
            default_check_interval=env.get_str("LINUXHUB_DEFAULT_CHECK_INTERVAL", "6h"),
            lock_lease_seconds=env.get_int("LINUXHUB_LOCK_LEASE_SECONDS", 1800),
            due_batch_limit=env.get_int("LINUXHUB_DUE_BATCH_LIMIT", 50),
            staging_ttl_hours=env.get_int("LINUXHUB_STAGING_TTL_HOURS", 72),
            temp_cleanup_hours=env.get_int("LINUXHUB_TEMP_CLEANUP_HOURS", 24),
            review_domain_change=env.get_bool("LINUXHUB_REVIEW_DOMAIN_CHANGE", True),
            require_redistribution_evidence=env.get_bool("LINUXHUB_REQUIRE_REDISTRIBUTION_EVIDENCE", True),
        )
        http = HttpSettings(
            timeout_seconds=env.get_float("LINUXHUB_HTTP_TIMEOUT_SECONDS", 30.0),
            download_timeout_seconds=env.get_float("LINUXHUB_HTTP_DOWNLOAD_TIMEOUT_SECONDS", 1800.0),
            connect_timeout_seconds=env.get_float("LINUXHUB_HTTP_CONNECT_TIMEOUT_SECONDS", 10.0),
            max_redirects=env.get_int("LINUXHUB_HTTP_MAX_REDIRECTS", 5),
            max_api_bytes=env.get_int("LINUXHUB_HTTP_MAX_API_BYTES", 20 * 1024 * 1024),
            max_html_bytes=env.get_int("LINUXHUB_HTTP_MAX_HTML_BYTES", 8 * 1024 * 1024),
            max_repo_bytes=env.get_int("LINUXHUB_HTTP_MAX_REPO_BYTES", 128 * 1024 * 1024),
            max_download_bytes=env.get_int("LINUXHUB_HTTP_MAX_DOWNLOAD_BYTES", 2 * 1024 * 1024 * 1024),
            retries=env.get_int("LINUXHUB_HTTP_RETRIES", 3),
            backoff_base_seconds=env.get_float("LINUXHUB_HTTP_BACKOFF_BASE_SECONDS", 1.0),
            backoff_max_seconds=env.get_float("LINUXHUB_HTTP_BACKOFF_MAX_SECONDS", 30.0),
            concurrency=env.get_int("LINUXHUB_HTTP_CONCURRENCY", 8),
            download_concurrency=env.get_int("LINUXHUB_HTTP_DOWNLOAD_CONCURRENCY", 3),
            user_agent=env.get_str("LINUXHUB_HTTP_USER_AGENT", HttpSettings().user_agent),
            allow_http=env.get_bool("LINUXHUB_HTTP_ALLOW_HTTP", False),
            allow_private_networks=env.get_bool("LINUXHUB_HTTP_ALLOW_PRIVATE_NETWORKS", False),
            verify_tls=env.get_bool("LINUXHUB_HTTP_VERIFY_TLS", True),
            domain_allowlist=env.get_list("LINUXHUB_DOMAIN_ALLOWLIST", DEFAULT_DOMAIN_ALLOWLIST),
        )
        mysql = MySQLSettings(
            host=env.get_str("LINUXHUB_MYSQL_HOST", "127.0.0.1"),
            port=env.get_int("LINUXHUB_MYSQL_PORT", 3306),
            user=env.get_str("LINUXHUB_MYSQL_USER", "linuxhub"),
            password=env.get_secret("LINUXHUB_MYSQL_PASSWORD"),
            database=env.get_str("LINUXHUB_MYSQL_DATABASE", "linuxhub"),
            tls=env.get_bool("LINUXHUB_MYSQL_TLS", True),
            ssl_ca=env.get_path("LINUXHUB_MYSQL_SSL_CA"),
            ssl_verify_cert=env.get_bool("LINUXHUB_MYSQL_SSL_VERIFY_CERT", True),
            ssl_verify_identity=env.get_bool("LINUXHUB_MYSQL_SSL_VERIFY_IDENTITY", True),
            pool_size=env.get_int("LINUXHUB_MYSQL_POOL_SIZE", 5),
            max_overflow=env.get_int("LINUXHUB_MYSQL_MAX_OVERFLOW", 5),
            connect_timeout_seconds=env.get_int("LINUXHUB_MYSQL_CONNECT_TIMEOUT_SECONDS", 10),
            read_timeout_seconds=env.get_int("LINUXHUB_MYSQL_READ_TIMEOUT_SECONDS", 60),
            write_timeout_seconds=env.get_int("LINUXHUB_MYSQL_WRITE_TIMEOUT_SECONDS", 60),
        )
        cos = CosSettings(
            enabled=env.get_bool("LINUXHUB_COS_ENABLED", True),
            secret_id=env.get_secret("LINUXHUB_COS_SECRET_ID"),
            secret_key=env.get_secret("LINUXHUB_COS_SECRET_KEY"),
            region=env.get_str("LINUXHUB_COS_REGION", "ap-guangzhou"),
            bucket=env.get_str("LINUXHUB_COS_BUCKET", ""),
            prefix=env.get_str("LINUXHUB_COS_PREFIX", "linuxhub/packages"),
            endpoint=env.get("LINUXHUB_COS_ENDPOINT"),
            multipart_threshold_bytes=env.get_int("LINUXHUB_COS_MULTIPART_THRESHOLD_BYTES", 8 * 1024 * 1024),
            part_size_bytes=env.get_int("LINUXHUB_COS_PART_SIZE_BYTES", 8 * 1024 * 1024),
            upload_concurrency=env.get_int("LINUXHUB_COS_UPLOAD_CONCURRENCY", 3),
            max_retries=env.get_int("LINUXHUB_COS_MAX_RETRIES", 3),
            object_acl=env.get_str("LINUXHUB_COS_OBJECT_ACL", "private"),
        )
        security = SecuritySettings(
            clamav_bin=env.get_str("LINUXHUB_CLAMAV_BIN", "clamscan"),
            clamav_required=env.get_bool("LINUXHUB_CLAMAV_REQUIRED", True),
            clamav_timeout_seconds=env.get_int("LINUXHUB_CLAMAV_TIMEOUT_SECONDS", 300),
            clamav_db_dir=env.get_path("LINUXHUB_CLAMAV_DB_DIR"),
            gpg_bin=env.get_str("LINUXHUB_GPG_BIN", "gpg"),
            gpg_keyring=env.get_path("LINUXHUB_GPG_KEYRING"),
            apt_require_signature=env.get_bool("LINUXHUB_APT_REQUIRE_SIGNATURE", False),
            rpm_require_signature=env.get_bool("LINUXHUB_RPM_REQUIRE_SIGNATURE", False),
            verify_upstream_sha256=env.get_bool("LINUXHUB_VERIFY_UPSTREAM_SHA256", True),
        )
        tools = ToolSettings(
            dpkg_deb_bin=env.get_str("LINUXHUB_DPKG_DEB_BIN", "dpkg-deb"),
            dpkg_bin=env.get_str("LINUXHUB_DPKG_BIN", "dpkg"),
            rpm_bin=env.get_str("LINUXHUB_RPM_BIN", "rpm"),
            file_bin=env.get_str("LINUXHUB_FILE_BIN", "file"),
            playwright_browsers_path=env.get_path("LINUXHUB_PLAYWRIGHT_BROWSERS_PATH"),
        )
        env_name = env.get_str("LINUXHUB_ENV", "production").strip().lower()
        if env_name not in {"development", "staging", "production"}:
            raise SettingsError("LINUXHUB_ENV must be development, staging or production")
        return cls(
            env=env_name,  # type: ignore[arg-type]
            log_level=env.get_str("LINUXHUB_LOG_LEVEL", "INFO").upper(),
            log_format=env.get_str("LINUXHUB_LOG_FORMAT", "json").lower(),  # type: ignore[arg-type]
            config_dir=env.get_path("LINUXHUB_CONFIG_DIR", Path("config")) or Path("config"),
            work_dir=env.get_path("LINUXHUB_WORK_DIR", Path("/tmp/linuxhub-collector"))
            or Path("/tmp/linuxhub-collector"),
            http=http,
            mysql=mysql,
            cos=cos,
            security=security,
            tools=tools,
            policy=policy,
        )
