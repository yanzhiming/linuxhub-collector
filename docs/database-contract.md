# 数据库契约

采集器使用腾讯云 MySQL 8.0。**表结构由独立 Server 项目的 Drizzle Migration 统一管理**，本仓库只包含 SQLAlchemy Core 的映射定义（[src/collector/db/schema.py](../src/collector/db/schema.py)），用于类型安全的 DML 和 `doctor` 的契约检查，绝不执行 `CREATE/ALTER/DROP`。

`python -m collector doctor --network` 会检查下文所有表与列是否存在；缺表/缺列会直接失败。采集器不会自动修复生产结构。

## 连接要求

- 生产环境必须 `LINUXHUB_MYSQL_TLS=true`，并保持 `SSL_VERIFY_CERT=true`、`SSL_VERIFY_IDENTITY=true`。
- 使用 `LINUXHUB_MYSQL_SSL_CA` 指向腾讯云 MySQL CA 证书。
- 账号最小权限：`SELECT, INSERT, UPDATE, DELETE` 于本契约表；不得授予 DDL 权限。
- 所有时间列使用 `DATETIME(6)`（UTC 写入，连接时区固定为 UTC）。

## 表清单

### `apps`

由 Server 侧创建/维护的软件主数据。采集器只读，用于确定本次要跑哪些应用。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `id` | VARCHAR(64) PK | 应用 ID，必须与 YAML 文件名/`id` 一致 |
| `name` | VARCHAR(200) | 中文名称 |
| `enabled` | TINYINT(1) | 是否参与采集 |
| `rule_path` | VARCHAR(255) | 规则文件的逻辑路径（展示/审计用） |
| `check_interval_seconds` | INT | 检查周期（秒），应与 YAML `check_interval` 保持一致 |
| `created_at` / `updated_at` | DATETIME(6) | 审计时间 |

> 采集器不会自动插入 `apps` 行。新增应用需要 Server 侧写入主数据并提供 YAML 规则，否则运行时会记录 `rule_missing` 失败任务。

### `app_collect_state`

每个应用一行的采集状态与任务锁。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `app_id` | VARCHAR(64) PK, FK → apps.id | 应用 |
| `last_checked_at` | DATETIME(6) | 最近一次检查时间 |
| `last_success_at` | DATETIME(6) | 最近成功时间 |
| `next_check_at` | DATETIME(6) | `collect --due` 的调度依据 |
| `last_published_version` | VARCHAR(120) | 最近发布的上游版本 |
| `consecutive_failures` | INT | 连续失败次数 |
| `locked_by` | VARCHAR(64) | 当前持有锁的 `run_id` |
| `locked_until` | DATETIME(6) | 锁租约到期时间 |
| `updated_at` | DATETIME(6) | 更新时间 |

锁语义：`claim_app` 在 `locked_until IS NULL OR locked_until < now` 时使用 `SELECT ... FOR UPDATE SKIP LOCKED` 领取，并把 `locked_by/locked_until` 更新为当前 run。`release_app` 在任务结束（无论成功失败）时清空锁。云构建并发运行时，未抢到锁的应用计入 `skipped`。

### `collector_runs`

一次 CLI 运行的汇总。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `run_id` | CHAR(26) PK | ULID |
| `mode` | VARCHAR(16) | `due` / `all` / `app` |
| `status` | VARCHAR(16) | `running` → `success` / `partial` / `failed` |
| `hostname` | VARCHAR(255) | 执行主机 |
| `collector_version` | VARCHAR(32) | 采集器版本 |
| `apps_total` / `apps_succeeded` / `apps_failed` / `apps_skipped` | INT | 汇总计数 |
| `error_summary` | TEXT | 前 20 条错误 |
| `started_at` / `finished_at` / `created_at` | DATETIME(6) | 时间 |

### `collect_jobs`

每个应用每次采集的独立任务。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `job_id` | CHAR(26) PK | ULID |
| `run_id` | CHAR(26) | 所属运行 |
| `app_id` | VARCHAR(64) | 应用 |
| `trigger` | VARCHAR(16) | `due` / `all` / `app` / `test` |
| `status` | VARCHAR(24) | `queued` / `running` / `success` / `failed` / `skipped` / `needs_review` |
| `source_name` | VARCHAR(64) | 实际命中的来源 |
| `detected_version` | VARCHAR(120) | 检测到的上游版本 |
| `published_count` / `review_count` / `attempts` | INT | 发布数、审核数、尝试数 |
| `error_code` / `error_message` | VARCHAR(64) / TEXT | 失败原因 |
| `duration_ms` | INT | 执行耗时 |
| `result` | JSON | 结构化结果（up_to_date、failures 等） |
| `started_at` / `finished_at` / `created_at` | DATETIME(6) | 时间 |

索引：`run_id`、`app_id`、`status`。

### `package_releases`

已发布安装包的唯一事实来源。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `id` | BIGINT PK AUTO_INCREMENT | 主键 |
| `app_id` | VARCHAR(64) | 应用 |
| `version` | VARCHAR(120) | **上游检测版本**（调度与对外版本） |
| `package_version` | VARCHAR(160) | 包原生元数据版本/EVR |
| `package_name` | VARCHAR(200) | DEB Package / RPM Name |
| `version_scheme` | VARCHAR(8) | `dpkg` / `rpm` |
| `format` | VARCHAR(8) | `deb` / `rpm` |
| `arch` | VARCHAR(24) | `x86_64` / `aarch64` / `all` / 预留架构 |
| `filename` | VARCHAR(255) | 原始厂商文件名 |
| `size_bytes` | BIGINT | 文件大小 |
| `sha256` | CHAR(64) | 下载后计算的哈希 |
| `distribution` | VARCHAR(20) | `mirror` / `upstream` / `external_repo` / `manual` |
| `object_key` / `object_url` | VARCHAR(512) / VARCHAR(1024) | COS 对象（非 mirror 为空） |
| `upstream_url` | TEXT | 上游下载地址 |
| `source_name` | VARCHAR(64) | 来源名 |
| `artifact_metadata` | JSON | 包元数据、source_host、job_id 等 |
| `status` | VARCHAR(16) | 默认 `published` |
| `published_at` / `created_at` / `updated_at` | DATETIME(6) | 时间 |

唯一键：`UNIQUE (app_id, format, arch, version)`。

写入规则：

- 同一 `(app_id, format, arch, version)` 已存在且 SHA256 相同：幂等复用，不重复插入。
- 同一键但 SHA256 不同：抛出 `ReleaseConflict`，**不覆盖已发布的安全版本**，改由 `review_tasks` 记录人工审核。
- 版本比较使用 `version` 字段（上游版本），并按 `format` 选择 dpkg 或 RPM 算法；`package_version` 只用于元数据一致性校验与展示。
- `mirror` 模式必须有 `object_key`；`upstream` / `external_repo` 模式的 `object_key` 为空。

### `release_audit`

发布审计流水。每次成功插入 `package_releases` 都会在同一事务写入一行 `action=published`，记录 `actor`、`job_id` 与版本/格式/架构/哈希/对象键。

### `review_tasks`

人工审核队列，用于阻止异常自动发布。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `review_id` | CHAR(26) UNIQUE | ULID |
| `app_id` | VARCHAR(64) | 应用 |
| `job_id` | CHAR(26) | 触发任务 |
| `reason` | VARCHAR(48) | 审核原因（见下） |
| `fingerprint` | CHAR(64) | 去重指纹 |
| `status` | VARCHAR(16) | 默认 `pending`，人工处理后为 `resolved` 等 |
| `summary` | TEXT | 可读摘要 |
| `details` / `candidate` | JSON | 异常详情与候选包信息 |
| `created_at` / `resolved_at` / `resolved_by` / `resolution_note` | DATETIME(6) / VARCHAR / TEXT | 处理信息 |

原因枚举：`same_version_different_hash`、`hash_mismatch`、`domain_changed`、`arch_changed`、`arch_missing`、`version_regression`、`signature_invalid`、`malware_detected`、`metadata_mismatch`、`unauthorized_redistribution`、`manual_publication_required`、`download_too_large`、`invalid_package`、`ambiguous_candidates`、`source_domain_unknown`。

指纹由 `(app_id, reason, version, format, arch, sha256, details)` 规范化 JSON 后 SHA256 计算；同一指纹处于 `pending` 时不会重复插入。

### `upload_staging`

先上传 COS、后提交数据库的恢复凭据。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `staging_id` | CHAR(26) UNIQUE | ULID |
| `job_id` / `app_id` | CHAR(26) / VARCHAR(64) | 任务与应用 |
| `object_key` | VARCHAR(512) | COS 对象键 |
| `sha256` / `size_bytes` | CHAR(64) / BIGINT | 本地文件校验值 |
| `state` | VARCHAR(16) | `pending` → `uploaded` → `committed`；失败为 `aborted`；清理后为 `orphaned` |
| `error_message` | TEXT | 失败原因 |
| `created_at` / `updated_at` | DATETIME(6) | 时间 |

状态机：

```text
pending --upload ok--> uploaded --publish transaction--> committed
   |                       |
   +--upload failed-------> aborted
                           +--cleanup: object unreferenced--> delete + orphaned
                           +--cleanup: object referenced----> committed
```

恢复策略：发布事务失败时 `uploaded` 行保留，COS 对象可用于下一次同哈希去重；`cleanup` 对超过 `LINUXHUB_STAGING_TTL_HOURS` 的 `pending/uploaded` 行检查对象是否存在、是否已被 `package_releases` 引用，再决定删除或标记。

### `collector_logs`

结构化日志持久化。

| 列 | 类型 | 说明 |
| --- | --- | --- |
| `id` | BIGINT PK | 主键 |
| `ts` | DATETIME(6) | 日志时间 |
| `run_id` / `job_id` / `app_id` | CHAR(26) / CHAR(26) / VARCHAR(64) | 关联上下文 |
| `level` | VARCHAR(10) | 日志级别 |
| `stage` | VARCHAR(40) | 阶段（discover/download/upload/publish 等） |
| `message` | TEXT | 已脱敏消息 |
| `context` | JSON | 已脱敏结构化上下文 |

日志按批写入（每次应用结束与运行结束 flush），日志写入失败不会中断采集。密码、Token、COS 密钥在进入数据库前已由 Redactor 替换。

## 事务与一致性

- `publish` 在单一事务中：锁定已有版本行 → 插入发布记录 → 插入 `release_audit` → 更新 `upload_staging=committed` → 更新 `app_collect_state`。任一步失败整体回滚。
- 死锁（MySQL 1205/1213）自动重试最多 3 次。
- COS 上传成功但事务失败时，数据库不会出现发布记录，staging 保持 `uploaded`，不会破坏已发布版本。
- `cleanup` 只删除未被 `package_releases` 引用的对象；已发布对象永远不删。
- 采集器不修改表结构，不执行 migration，不创建触发器。

## 最小初始化（由 Server 侧执行）

Server Migration 创建表后，至少需要为每个应用写入：

```sql
INSERT INTO apps (id, name, enabled, rule_path, check_interval_seconds, created_at, updated_at)
VALUES ('example-app', '示例应用', 1, 'config/apps/example-app.yaml', 21600, UTC_TIMESTAMP(6), UTC_TIMESTAMP(6));
```

`app_collect_state` 行可省略；采集器首次 `claim_app` 时会幂等插入（`next_check_at` 为空即视为到期）。
