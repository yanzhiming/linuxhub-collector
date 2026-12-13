# 部署说明

## 运行模型

采集器是**一次性 CLI 任务**，不是守护进程：

```text
云构建定时触发 → 拉取仓库 → 构建镜像 → 运行一个 collect 命令 → 退出 → 容器销毁
```

所有需要保留的状态都在 MySQL（任务、发布、审核、日志）与 COS（安装包）中。临时下载目录位于容器 `/tmp`，销毁后即丢弃。定时调度、并发控制、超时与告警全部由云构建平台负责；采集器自身通过 MySQL 行锁避免同一应用被并发采集。

## 前置条件

- Python 3.12（镜像已内置）与 `uv`（镜像已内置）
- 系统工具：`dpkg-deb`、`dpkg`、`rpm`、`gpg`、`clamscan`、`freshclam`
- 腾讯云 MySQL 8.0（开启 TLS）与可用的 CA 证书
- 腾讯云 COS 存储桶与最小权限子账号
- 出站访问：应用官网/官方仓库、GitHub API、COS、MySQL

## 构建镜像

```bash
docker build -t linuxhub-collector:latest .

# 离线构建 / 运行时挂载病毒库
docker build --build-arg CLAMAV_DB=skip -t linuxhub-collector:latest .

# 需要 Playwright 动态采集时
docker build --build-arg INSTALL_PLAYWRIGHT=1 -t linuxhub-collector:latest .
```

默认 `CLAMAV_DB=update` 会在构建阶段执行 `freshclam` 下载病毒库。生产建议在镜像构建阶段更新，或把 `/var/lib/clamav` 作为只读卷挂载；`LINUXHUB_CLAMAV_REQUIRED=true` 时缺失 `clamscan` 会直接阻止发布（fail-closed）。

镜像以非 root 用户 `collector`（UID 10001）运行，入口为 `python -m collector`。

## 环境变量与密钥

复制 [.env.example](../.env.example) 作为字段清单。生产环境**只通过云构建的密钥管理注入环境变量**，不要把凭证写入镜像、仓库或 YAML 规则。

关键变量：

| 变量 | 说明 |
| --- | --- |
| `LINUXHUB_ENV` | 生产必须为 `production` |
| `LINUXHUB_MYSQL_*` | 主机、端口、账号、密码、库名 |
| `LINUXHUB_MYSQL_TLS` | 生产强制 `true` |
| `LINUXHUB_MYSQL_SSL_CA` | 腾讯云 MySQL CA 路径 |
| `LINUXHUB_COS_*` | SecretId/SecretKey/Bucket/Region/Prefix |
| `LINUXHUB_GITHUB_TOKEN` | 可选，提高 GitHub API 限额 |
| `LINUXHUB_CLAMAV_REQUIRED` | 生产保持 `true` |
| `LINUXHUB_DOMAIN_ALLOWLIST` | 全局域名白名单，支持 `*.example.com` |

生产校验（启动即失败）：

- `LINUXHUB_ENV=production` 时禁止明文 HTTP、禁止私网访问、必须启用 MySQL TLS 与证书校验。
- `Settings.from_env` 会拒绝非法布尔值、端口、周期等配置。
- COS 凭证在上传或 `doctor --network` 时才强制校验，便于 CI 中只跑 `validate`。

## MySQL 准备

表结构由 Server 项目的 Drizzle Migration 创建，采集器不会执行 DDL。上线前：

1. Server 侧完成 migration，确保 [数据库契约](database-contract.md) 中 9 张表与列齐全。
2. 创建采集专用账号，仅授予 DML：

```sql
CREATE USER 'linuxhub_collector'@'%' IDENTIFIED BY '<strong-password>';
GRANT SELECT, INSERT, UPDATE, DELETE ON linuxhub.* TO 'linuxhub_collector'@'%';
```

3. 由 Server 侧写入 `apps` 主数据（`enabled`、`rule_path`、`check_interval_seconds`），并保证仓库 `config/apps/<id>.yaml` 存在。
4. 运行 `python -m collector doctor --network`，确认 `mysql` 与 `mysql-schema` 均为 OK。

不要给采集账号 DDL 权限；`doctor` 只做只读契约检查。

## COS 准备

建议使用独立子账号与最小权限策略（按实际存储桶/前缀收紧）：

```json
{
  "version": "2.0",
  "statement": [
    {
      "effect": "allow",
      "action": [
        "name/cos:PutObject",
        "name/cos:GetObject",
        "name/cos:HeadObject",
        "name/cos:DeleteObject",
        "name/cos:InitiateMultipartUpload",
        "name/cos:UploadPart",
        "name/cos:CompleteMultipartUpload",
        "name/cos:AbortMultipartUpload",
        "name/cos:ListParts"
      ],
      "resource": [
        "qcs::cos:ap-guangzhou:uid/1250000000:linuxhub-packages-1250000000/linuxhub/packages/*"
      ]
    }
  ]
}
```

对象路径固定为：

```text
{prefix}/{app_id}/{version}/{format}/{arch}/{sha256前16位}/{filename}
```

对象元数据写入 `sha256`、`size`、`app`、`version`、`format`、`arch`、`job`、`source`；上传完成后立即 `HEAD` 校验大小与 `sha256` 元数据，校验通过才提交数据库。

## 调度与并发

- 用云构建 cron 触发 `collect --due`，建议每 30–60 分钟一次；`--due` 只处理 `next_check_at` 已到期的应用。
- 每日低峰执行一次 `cleanup`，清理过期临时目录和未发布的孤立 COS 对象。
- 允许并发运行：`app_collect_state` 的 `locked_by/locked_until` 使用 `FOR UPDATE SKIP LOCKED`，未抢到锁的应用记为 `skipped`，不会重复发布。
- 单次运行超时应大于最长下载时间（`LINUXHUB_HTTP_DOWNLOAD_TIMEOUT_SECONDS`，默认 1800 秒）。
- 云构建失败会体现在退出码：`0` 全部成功，`1` 有失败应用或清理错误，`2` 参数/配置错误。

示例见 [deploy/coding-pipeline.yml](../deploy/coding-pipeline.yml)。关键点：

1. 构建一次镜像；
2. 先运行 `validate`（无网络、无数据库）；
3. 再运行 `collect --due`；
4. 最后运行 `cleanup`（可与 collect 分属不同定时任务）。

## 网络与安全

- 生产禁止 `LINUXHUB_HTTP_ALLOW_HTTP=true` 与 `LINUXHUB_HTTP_ALLOW_PRIVATE_NETWORKS=true`。
- 每个请求和每一次重定向都经过域名白名单校验，并解析 IP 拒绝私网/回环/链路本地地址，防止 SSRF。
- 仅在确实需要时通过 `allow_domains`（应用级/来源级）或 `LINUXHUB_DOMAIN_ALLOWLIST` 扩白名单。
- 上游 Token 通过 `token_env` 指定的环境变量读取；日志统一脱敏。
- 不安装、不执行采集到的软件包；`dpkg-deb`/`rpm` 仅做查询。
- 仓库签名校验（可选）需要 `LINUXHUB_GPG_KEYRING` 与受信任公钥。

## 发布与恢复

正常路径：

```text
下载 → 校验 → ClamAV → COS 上传 → HEAD 校验 → MySQL 事务（release + audit + staging committed + state）
```

异常路径：

- COS 上传失败：`upload_staging` 标记 `aborted`，任务失败，不影响既有发布。
- COS 成功但 MySQL 事务失败：`upload_staging` 保持 `uploaded`，COS 对象保留；下一次同哈希发布可直接复用，`cleanup` 在 TTL 后删除未被引用的对象。
- 同版本不同哈希 / 域名变化 / 架构变化 / 版本倒退 / 签名异常 / 病毒命中：只创建 `review_tasks`，不覆盖已发布版本。
- 人工处理后重新运行 `collect --app APP_ID` 即可。

## 监控建议

```sql
-- 最近运行
SELECT run_id, mode, status, apps_total, apps_succeeded, apps_failed, apps_skipped,
       started_at, finished_at
FROM collector_runs ORDER BY started_at DESC LIMIT 20;

-- 待人工审核
SELECT app_id, reason, COUNT(*) AS pending
FROM review_tasks WHERE status = 'pending'
GROUP BY app_id, reason ORDER BY pending DESC;

-- 未完成的上传
SELECT staging_id, app_id, object_key, state, created_at
FROM upload_staging WHERE state IN ('pending', 'uploaded') ORDER BY created_at;

-- 最近失败任务
SELECT job_id, app_id, error_code, LEFT(error_message, 200), finished_at
FROM collect_jobs WHERE status = 'failed' ORDER BY finished_at DESC LIMIT 50;
```

## 故障排查

| 现象 | 排查 |
| --- | --- |
| `doctor` 报 `mysql-schema` | Server migration 未执行或列名不一致 |
| `dpkg-deb not found` | 镜像缺少 `dpkg`，或 `LINUXHUB_DPKG_DEB_BIN` 路径错误 |
| `ClamAV binary not available` | 未安装 `clamav` 或 `LINUXHUB_CLAMAV_DB_DIR` 无病毒库 |
| `blocked_url` | 来源域名不在白名单，或解析到私网地址 |
| 发布数为 0 且 `needs_review` | 查询 `review_tasks` 对应原因 |
| COS `403` | 子账号策略缺少对应 action 或资源前缀不匹配 |
| `cleanup` 报 COS disabled | 恢复 `LINUXHUB_COS_ENABLED=true` 后再清理 |

## 回滚

采集器不修改表结构，回滚只需回退镜像版本。已发布的 `package_releases` 与 COS 对象保持不动；如需下架某个版本，由 Server 侧管理流程修改 `status` 并触发 CDN/索引更新，采集器不会删除已发布对象。
