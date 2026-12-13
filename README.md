# linuxhub-collector

LinuxHub 桌面软件自动化采集器：面向中国大陆 Linux 用户，收集国产软件、商业软件、开源桌面软件以及发行版官方源未收录的应用。

采集器只处理 **DEB / RPM**，始终保留厂商原始安装包，不做格式转换、不二次打包。本仓库是独立 Git 仓库，职责边界固定为：

- 读取 YAML 规则并从 MySQL 获取待采集任务
- 版本发现、安装包定位、分发授权检查
- 流式下载、真实文件类型校验、包元数据解析、版本比较
- SHA256 校验、上游哈希/签名校验、ClamAV 安全扫描
- 腾讯云 COS 分块上传、哈希去重、对象存在性校验
- MySQL 事务提交、采集日志持久化、临时文件清理

**不包含** Web 服务、管理后台、应用商店前端、桌面客户端或常驻守护进程。采集器是一次性 CLI 任务，由云构建平台负责定时调度；构建容器销毁后，全部业务状态保存在 MySQL 与 COS 中。

## 技术栈

Python 3.12 · uv · Typer · httpx/asyncio · BeautifulSoup4 + lxml · JMESPath · defusedxml · PyYAML · Pydantic · nvchecker · Playwright · SQLAlchemy Core · PyMySQL · cos-python-sdk-v5 · pytest · dpkg-deb/dpkg · rpm/librpm · ClamAV · MySQL 8.0 · 腾讯云 COS。

## 目录结构

```text
config/apps/               每款软件一个 YAML 规则（新增普通应用无需改 Python）
src/collector/
  adapters/                GitHub/GitLab/APT/RPM/JSON/Electron/固定链接/HTML/Playwright/nvchecker/自定义
  config/                  Pydantic 规则模型与 YAML 加载器
  db/                      SQLAlchemy Core 表契约与 MySQL 仓储
  http/                    异步 HTTP 客户端、域名白名单与 SSRF 防护
  packages/                dpkg-deb / rpm 元数据解析、真实文件类型、版本比较
  pipeline/                发现 → 选择 → 校验 → 上传 → 发布 → 清理
  security/                SHA256/SHA512、RPM 签名、ClamAV、仓库签名
  storage/                 COS 分块上传、去重、对象校验
  util/                    架构、版本算法、URL、脱敏、ULID、压缩、deb822
tests/                     单元、集成、数据库接口、COS、失败恢复测试
docs/                      数据库契约、部署说明、规则参考
deploy/                    云构建示例
```

## 快速开始

```bash
uv sync --python 3.12
cp .env.example .env         # 按需填写，密钥只放环境变量

# 无网络、无数据库，只校验 YAML 规则
uv run python -m collector validate

# 只做版本发现，不下载、不写库
uv run python -m collector discover --app veracrypt

# 下载并验证单个应用，不写 MySQL / COS
uv run python -m collector test --app veracrypt

# 体检（工具、规则、凭证、工作目录）
uv run python -m collector doctor

# 生产采集（需要 MySQL；--network 额外验证 MySQL/COS 连通性）
uv run python -m collector doctor --network
uv run python -m collector collect --due
```

## 命令

| 命令                                         | 说明                           |
| ------------------------------------------ | ---------------------------- |
| `python -m collector collect --due`        | 采集 MySQL 中已到检查时间的应用（单次运行）    |
| `python -m collector collect --all`        | 采集全部启用应用                     |
| `python -m collector collect --app APP_ID` | 只采集一个应用                      |
| `python -m collector discover --all`       | 只做版本发现，输出候选包                 |
| `python -m collector test --app APP_ID`    | 下载、解析、校验候选包，不发布              |
| `python -m collector validate`             | 校验 `config/apps` 下全部 YAML 规则 |
| `python -m collector doctor`               | 检查 Python、工具链、规则、凭证与工作目录     |
| `python -m collector cleanup`              | 清理过期临时目录与孤立 COS 对象           |

`collect` 的退出码：`0` 全部成功，`1` 存在失败应用，`2` 参数或配置错误。

## 采集流水线

每个应用独立执行，单个应用失败不会中断其他应用：

1. 读取 YAML 规则，从 MySQL 读取应用与 `next_check_at`，使用行锁领取任务。
2. 按 `priority` 依次尝试主来源与备用来源，统一输出 `Artifact` 候选。
3. 按 `(format, arch)` 选择每个组合的最高版本；过滤预发布、pin/min/max、排除规则。
4. 分发授权检查：`mirror` 必须有明确的再分发依据；`manual` 只生成审核任务。
5. 流式下载到临时文件，边下载边计算 SHA256，执行大小、超时、重试、域名与并发限制。
6. 使用魔数验证真实文件类型，拒绝把 HTML/ELF/压缩包当作安装包。
7. `dpkg-deb` / `rpm` 提取原生元数据（不安装、不执行包内脚本）。
8. 使用 dpkg 或 librpm 规则比较版本，禁止字符串排序或统一 SemVer。
9. 校验上游 SHA256/SHA512、可选 RPM 签名、ClamAV 扫描。
10. `mirror` 模式下按 `{prefix}/{app}/{version}/{format}/{arch}/{sha前16位}/{filename}` 上传 COS，校验对象大小与元数据。
11. 在一个 MySQL 事务中写入发布记录、审计记录并提交 staging 状态。
12. 写入 `collect_jobs`、`collector_logs`，更新 `app_collect_state`，清理临时目录。

以下情况会创建人工审核任务，绝不自动发布：同版本不同哈希、官方下载域名变化、架构变化/缺失、版本倒退、签名异常、恶意扫描命中、上游版本与包元数据不一致、下载超限、无效安装包、尚未获得镜像授权、`manual` 发布。

## 配置规则

规则位于 [config/apps](config/apps)，每款软件一个 YAML 文件，文件名必须等于 `id`。完整字段说明见 [docs/rules.md](docs/rules.md)。

```yaml
schema_version: 1
id: example-app
name: 示例应用
name_en: Example App
website: https://example.com
category: utilities
developer:
  name: Example Inc.
license:
  type: open_source
  spdx: MIT
distribution: mirror
redistribution:
  allowed: true
  basis: MIT license permits redistribution
  evidence_url: https://example.com/LICENSE
  reviewed_by: security@linuxhub
  reviewed_at: 2026-01-01
formats: [deb, rpm]
architectures: [x86_64, aarch64, all]
check_interval: 6h
version_scheme: auto
release:
  review_domain_change: true
sources:
  - name: github
    kind: github_release
    repo: example/example-app
    match:
      filename: '\.(deb|rpm)$'
```

新增普通应用只新增 YAML，不需要修改 Python。只有经过代码审核的特殊来源才使用 `kind: custom`，并必须在 `collector.adapters.custom.registry` 注册。

## 版本比较

- DEB：`epoch:upstream-revision`，`~` 排在空串之前，缺失 revision 视为空串，与 `dpkg --compare-versions` 一致。
- RPM：`rpmvercmp` 的忠实移植（数字段/字母段、`~`、`^`），`epoch:version-release` 使用 librpm EVR 语义。
- 数据库中的 `version` 保存上游检测版本，`package_version` 保存包原生元数据版本；两者一致性由 `upstream_matches_package` 校验。

## 安全模型

- 所有密钥仅来自环境变量；日志与异常信息统一脱敏，禁止输出密码、Token、COS 密钥。
- 生产环境强制 MySQL TLS + 证书校验，禁止明文 HTTP 与私网访问。
- 每个请求和每一次重定向都经过域名白名单与 SSRF 校验；未授权域名直接阻断。
- 不执行来自网页、安装包、第三方配置或 AI 生成内容的任意命令；包解析只调用 `dpkg-deb`/`rpm` 查询。
- ClamAV 为发布前置条件；生产环境缺失扫描器时 fail-closed。
- AI 辅助只能生成候选 YAML，必须经过人工审核，不能直接发布。

## 数据库与 COS

- 表结构由独立 Server 项目的 Drizzle Migration 管理，采集器**不会**执行 DDL。
- 采集器只做 DML，依赖事务、幂等写入、`FOR UPDATE SKIP LOCKED` 任务锁与 `upload_staging` 恢复机制。
- 上传先于发布：只有 COS 对象校验成功后才提交发布记录；数据库提交失败时保留 `uploaded` staging 行，由 `cleanup` 或下一次运行恢复/清理。

详见 [docs/database-contract.md](docs/database-contract.md)。

## 部署

提供 [Dockerfile](Dockerfile)、锁定的 [uv.lock](uv.lock)、[.env.example](.env.example) 与 [deploy/coding-pipeline.yml](deploy/coding-pipeline.yml) 云构建示例。完整步骤、权限、ClamAV 病毒库与调度说明见 [docs/deployment.md](docs/deployment.md)。

```bash
docker build -t linuxhub-collector .
docker run --rm --env-file .env linuxhub-collector collect --due
```

## 测试

```bash
uv run pytest -q                       # 默认跳过需要真实 MySQL / COS 的用例
uv run pytest -m "not mysql and not cos"
```

工具链测试可显式指定二进制：

```bash
LINUXHUB_TEST_DPKG_DEB=/usr/bin/dpkg-deb uv run pytest -q
```

没有 `dpkg-deb` 的机器上，DEB 流水线用例会自动跳过；生产镜像、Debian/Ubuntu 或 CI 容器中设置上述变量即可完整运行。

真实环境集成测试（默认跳过）：

```bash
LINUXHUB_TEST_MYSQL_DSN='mysql+pymysql://user:pass@host:3306/linuxhub_ci' uv run pytest -m mysql
LINUXHUB_TEST_COS_SECRET_ID=... LINUXHUB_TEST_COS_SECRET_KEY=... \
  LINUXHUB_TEST_COS_BUCKET=... uv run pytest -m cos
```

测试覆盖：dpkg/RPM 版本算法与真实工具对照、规则校验、SSRF/脱敏、HTTP 重试与流式下载、各采集适配器、DEB/RPM 元数据、COS 分块/去重/中止、镜像发布、同版本异哈希、版本倒退、域名变化、架构缺失、恶意扫描、数据库失败恢复、清理与 CLI。

## 非目标

不实现 Web 服务、管理后台、商店前端、桌面客户端、包格式转换、二次打包、常驻队列/守护进程，也不自动修改生产数据库结构。
