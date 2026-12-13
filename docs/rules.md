# 采集规则参考

每款软件一个 YAML 文件，位于 `config/apps/<app_id>.yaml`，文件名（不含扩展名）必须等于 `id`。规则由 Pydantic 严格校验，未知字段、重复 YAML 键、非法正则、非法 URL 都会直接报错。

```bash
python -m collector validate
python -m collector discover --app <app_id>
python -m collector test --app <app_id>
```

新增普通应用只需要新增 YAML；只有经过代码审核的特殊来源才允许 `kind: custom`。

## 顶层字段

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `schema_version` | 是 | 固定为 `1` |
| `id` | 是 | `^[a-z0-9][a-z0-9._-]{1,63}$`，必须等于文件名 |
| `name` | 是 | 中文名称，1–120 字符 |
| `name_en` | 否 | 英文名称 |
| `website` | 是 | 官方网站，绝对 http(s) URL |
| `category` | 否 | `audio_video`/`browser`/`communication`/`development`/`education`/`games`/`graphics`/`office`/`productivity`/`security`/`system`/`utilities`/`other` |
| `developer` | 是 | `{name, url?}` |
| `license` | 是 | `{type, spdx?, url?}`，`type` 见下 |
| `distribution` | 是 | `mirror` / `upstream` / `external_repo` / `manual` |
| `redistribution` | 否 | 再分发授权证据，`mirror` 模式必填 |
| `formats` | 是 | `deb` / `rpm`，至少一个，不可重复 |
| `architectures` | 否 | 默认 `[x86_64, aarch64, all]`；可加 `loongarch64`、`riscv64`（预留） |
| `check_interval` | 否 | 如 `6h`、`30m`、`7d`，默认 `6h` |
| `version_scheme` | 否 | `auto`（默认）/ `dpkg` / `rpm`；`auto` 按包格式选择 |
| `sources` | 是 | 主来源列表，至少一个 `enabled: true` |
| `fallback_sources` | 否 | 主来源全部失败后尝试 |
| `release` | 否 | 版本策略，见下 |
| `limits` | 否 | `max_download_bytes`、`max_artifacts`（默认 20） |
| `allow_domains` | 否 | 应用级额外域名白名单 |
| `maintainer` / `last_reviewed` / `notes` | 否 | 维护信息 |

`license.type`：`open_source` / `freeware` / `commercial` / `proprietary` / `unknown`。

## 分发授权

| 模式 | 行为 |
| --- | --- |
| `mirror` | 下载并上传 COS；必须 `redistribution.allowed=true` 且有 `basis`；非开源软件还必须有 `evidence_url`、`reviewed_by`、`reviewed_at` |
| `upstream` | 只记录版本与上游下载地址，不镜像；适用于闭源/商业软件 |
| `external_repo` | 官方仓库分发，不镜像 |
| `manual` | 不下载、不发布，只创建人工审核任务 |

`mirror` 缺少授权时规则校验失败；运行期再次强制检查，授权校验是发布的前置条件。闭源软件默认使用 `upstream` 或 `manual`。

## 通用来源字段

所有来源都支持：

| 字段 | 说明 |
| --- | --- |
| `name` | `^[a-z0-9][a-z0-9_-]{0,63}$`，同一应用内唯一 |
| `kind` | 来源类型（见下） |
| `priority` | 数字，越小越优先，默认 100 |
| `enabled` | 默认 `true` |
| `allow_domains` | 来源级额外域名白名单 |
| `headers` | 附加请求头；值支持 `${ENV:NAME}`，禁止换行 |
| `match` | 候选过滤规则，见下 |

### `match`

| 字段 | 说明 |
| --- | --- |
| `filename` | 文件名必须匹配的正则 |
| `exclude_filename` | 文件名排除正则 |
| `url_pattern` | URL 必须匹配的正则 |
| `formats` | 只接受指定包格式 |
| `architectures` | 只接受指定架构 |
| `version_from_filename` | 从文件名提取版本；必须有捕获组，取 group(1) |
| `exclude_prerelease` | 默认 `true`，过滤 alpha/beta/rc/nightly 等 |
| `case_sensitive` | 默认 `false` |

### `release`

| 字段 | 说明 |
| --- | --- |
| `channel` | 默认 `stable`，仅作标记 |
| `allow_prerelease` | 默认 `false` |
| `allow_downgrade` | 预留；版本倒退始终创建审核任务 |
| `pin_version` | 只接受该版本 |
| `normalize` | 版本归一化正则，必须有捕获组，取 group(1) |
| `ignore` | 版本排除正则列表 |
| `min_version` / `max_version` | 版本范围（按包格式原生算法比较） |
| `review_domain_change` | 默认 `true`；下载域名变化时创建审核任务 |

## 来源类型

### `github_release`

```yaml
sources:
  - name: github
    kind: github_release
    repo: veracrypt/VeraCrypt
    priority: 10
    token_env: LINUXHUB_GITHUB_TOKEN
    tag_strip_prefix: "VeraCrypt_"
    match:
      filename: 'Debian-12-amd64\.deb$'
      exclude_prerelease: true
```

字段：`repo`（`owner/name`）、`api_base`（默认 `https://api.github.com`）、`token_env`、`include_drafts`、`max_pages`（默认 2）、`tag_strip_prefix`（默认 `v`）、`include_prerelease`。

只从 release assets 中取 `.deb`/`.rpm`；优先使用 `digest` 中的 SHA256。403/401 会提示配置 Token，404 视为来源不可用。

### `gitlab_release`

```yaml
sources:
  - name: gitlab
    kind: gitlab_release
    host: https://gitlab.com
    project: group/project
    tag_strip_prefix: v
```

字段：`host`、`project`、`token_env`（默认 `LINUXHUB_GITLAB_TOKEN`）、`tag_strip_prefix`、`include_upcoming`。

### `direct`

固定链接、版本模板或校验文件。

```yaml
sources:
  - name: official
    kind: direct
    url_template: https://example.com/app_{version}_amd64.deb
    version_url: https://example.com/latest.json
    version_jmespath: version
    filename_template: app_{version}_amd64.deb
    sha256_url_template: https://example.com/app_{version}_amd64.deb.sha256
    sha256_regex: '\b([a-fA-F0-9]{64})\b'
    format: deb
    arch: x86_64
```

规则：

- 必须提供 `url` 或 `url_template`；`url_template` 必须包含 `{version}`。
- `version_url` + `version_regex`（group 1）或 `version_jmespath` 用于版本检测。
- 未提供版本端点时，从 URL/文件名用 `match.version_from_filename` 或通用版本正则推断。
- `sha256_url_template` 拉取校验文件，用 `sha256_regex` 提取哈希；未配置则不强制上游哈希。
- `format` / `arch` 可显式指定，否则从文件名推断。

### `json_api`

```yaml
sources:
  - name: api
    kind: json_api
    url: https://example.com/api/releases
    params:
      channel: stable
    mapping:
      items: releases
      version: version
      url: url
      filename: file
      sha256: digest
      size: size
      arch: arch
      format: kind
    arch_map:
      amd64: x86_64
      arm64: aarch64
    format_map:
      debian: deb
      redhat: rpm
    default_format: deb
    default_arch: x86_64
    version_prefix: v
    single: false
```

`mapping.items` 为空时把整个响应当作单个对象。`filename` 为空时从 URL 推断。`size` 支持 `1234`、`1.5 MB`、`2MiB` 等。

### `apt_repo`

```yaml
sources:
  - name: google-apt
    kind: apt_repo
    base_url: https://dl.google.com/linux/chrome/deb
    dist: stable
    components: [main]
    package: google-chrome-stable
    source_archs: [x86_64]
    include_arch_all: true
    require_signature: false
```

- 标准布局：`{base_url}/dists/{dist}/{component}/binary-{amd64|arm64}/Packages{.xz,.gz,.bz2,}`。
- `flat: true` 时直接读取 `{base_url}/Packages*`，此时 `dist`/`components` 必须为空。
- `package` 支持 shell 通配（`fnmatch`）。
- 解析 `Package`、`Version`、`Architecture`、`Filename`、`Size`、`SHA256`。
- `require_signature: true` 时校验 `InRelease`/`Release.gpg`，需要 `keyring` 与 `LINUXHUB_GPG_*`。

### `rpm_repo`

```yaml
sources:
  - name: chrome-rpm
    kind: rpm_repo
    base_url: https://dl.google.com/linux/chrome/rpm/stable/x86_64
    package: google-chrome-stable
    source_archs: [x86_64]
```

- `mode: repomd`（默认）：读取 `repomd_path`（默认 `repodata/repomd.xml`），再读取 primary 元数据（支持 `.gz`/`.xz`/`.bz2`；不支持的 `.zst` 会明确报错）。
- `mode: directory`：读取 `index_url` 或 `base_url` 的 HTML 目录列表，按 `name-version-release.arch.rpm` 解析。
- `package` 支持通配；版本以 `EVR` 形式输出（如 `1.2.3-1.el9`）。

### `electron`

```yaml
sources:
  - name: electron
    kind: electron
    channel_url: https://example.com/latest-linux.yml
    format: deb
    default_arch: x86_64
```

读取 electron-builder 的 `latest-linux.yml`/`.json`，取 `version` 与 `files`。只接受扩展名与 `format` 一致的条目（AppImage/snap/pacman 会被忽略）。支持 `sha512`。

### `html`

```yaml
sources:
  - name: downloads
    kind: html
    page_url: https://example.com/download
    default_format: deb
    selectors:
      item: "tr.release"
      version: "td.version"
      link: "a.download"
      filename: "td.filename"
      sha256: "td.sha256"
      size: "td.size"
      arch: "td.arch"
      format: "td.format"
      row_filter: "(Linux)"
      version_regex: 'v?([0-9.]+)'
      page_version_regex: 'Latest version: ([0-9.]+)'
```

`selectors.item` 必填；`link` 默认 `a`，`link_attribute` 默认 `href`。版本按以下顺序确定：`version` 选择器 → `version_regex` → `page_version_regex` → `match.version_from_filename` → 文件名推断。支持 `arch_map`、`default_arch`。

### `playwright`

```yaml
sources:
  - name: dynamic
    kind: playwright
    page_url: https://example.com/download
    wait_for: "#downloads"
    wait_until: networkidle
    timeout_ms: 30000
    selectors:
      item: ".release"
      link: "a"
    default_format: rpm
```

字段与 `html` 相同，额外支持 `wait_for`、`wait_until`（`load`/`domcontentloaded`/`networkidle`）、`timeout_ms`。仅在官方 API/仓库不可用时使用。

### `nvchecker`

```yaml
sources:
  - name: nvchecker
    kind: nvchecker
    source_type: github
    settings:
      repo: example/app
    url_template: https://example.com/app_{version}_amd64.deb
    filename_template: app_{version}_amd64.deb
    format: deb
    default_arch: x86_64
```

版本检测交给 nvchecker，下载地址由模板生成。

### `custom`

```yaml
sources:
  - name: special
    kind: custom
    collector: vendor_portal
    options:
      channel: stable
```

只允许引用 `collector.adapters.custom.registry` 中已注册、经过代码审核的采集器；`validate`/`doctor` 会拒绝未注册名称。普通应用禁止使用 `custom`。

## 完整示例

```yaml
schema_version: 1
id: example-app
name: 示例应用
name_en: Example App
website: https://example.com
category: utilities
developer:
  name: Example Inc.
  url: https://example.com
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
  allow_prerelease: false
  review_domain_change: true
limits:
  max_download_bytes: 1073741824
  max_artifacts: 20
sources:
  - name: github
    kind: github_release
    repo: example/example-app
    priority: 10
    match:
      filename: '\.(deb|rpm)$'
      exclude_prerelease: true
fallback_sources:
  - name: homepage
    kind: html
    priority: 50
    page_url: https://example.com/download
    selectors:
      item: "tr.release"
      link: "a.download"
      filename: "td.filename"
    default_format: deb
```

## 校验清单

- 文件名 stem 与 `id` 一致，仓库内 `id` 唯一。
- YAML 不允许重复键。
- `mirror` 必须有授权依据；闭源镜像必须有证据与审核记录。
- 至少一个启用的主来源；来源 `name` 不得重复。
- `pin_version`/`min_version`/`max_version` 必须符合对应包格式的版本语法。
- 正则必须有捕获组（需要提取的字段）且可编译。
- 域名只写 host，允许 `*.suffix`，不允许 scheme、路径或空格。
