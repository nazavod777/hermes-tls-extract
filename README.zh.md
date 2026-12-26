<div align="center">

<img src="assets/hero.svg" width="800" alt="终端演示：hermes tls-extract doctor --live 验证 JA4 与 Akamai HTTP/2 指纹，随后并行提取 4 个 URL 在 637.74 ms 内完成"><br><br>

<img src="assets/b-hermes.svg" height="28" alt="Hermes 插件"> <img src="assets/b-python.svg" height="28" alt="Python 3.11+"> <img src="assets/b-tls.svg" height="28" alt="TLS JA4 / H2 / H3"> <img src="assets/b-async.svg" height="28" alt="并行异步"><br>
<img src="assets/b-spa-pdf.svg" height="28" alt="SPA + PDF"> <img src="assets/b-zero-keys.svg" height="28" alt="零 API 密钥"> <img src="assets/b-mit.svg" height="28" alt="MIT 许可证"><br><br>

<a href="README.md">🇬🇧 English</a> · <a href="README.ru.md">🇷🇺 Русский</a> · <a href="README.zh.md">🇨🇳 中文</a><br><br>

[![CI](https://github.com/nazavod777/hermes-tls-extract/actions/workflows/ci.yml/badge.svg)](https://github.com/nazavod777/hermes-tls-extract/actions/workflows/ci.yml)

</div>

# 🛡️ hermes-tls-extract

> **本地 TLS/HTTP2/HTTP3 浏览器指纹模拟 `web_extract` 后端** — 原生 <img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"> 插件、独立 <img src="assets/c-python.svg" height="20" align="absmiddle" alt="Python"> CLI 与同步/异步库，内置真实 <img src="assets/c-chrome.svg" height="20" align="absmiddle" alt="Chrome"> <img src="assets/c-firefox.svg" height="20" align="absmiddle" alt="Firefox"> <img src="assets/c-safari.svg" height="20" align="absmiddle" alt="Safari"> 指纹，支持 <img src="assets/c-linux.svg" height="20" align="absmiddle" alt="Linux"> <img src="assets/c-macos.svg" height="20" align="absmiddle" alt="macOS"> <img src="assets/c-windows.svg" height="20" align="absmiddle" alt="Windows">。

`hermes-tls-extract` 用高速本地提取引擎替代付费云端网页提取服务。在 Hermes Agent 中，它以 `web.extract_backend: tls-extract` 原生注册（可搭配任意 `web.search_backend`），同时完整复用 Hermes 内置的 `web_extract` 工具契约、磁盘缓存、URL 敏感信息校验与截断机制。在 Hermes 之外，它也可作为独立 CLI（`hermes-tls-extract` / `python -m tls_extract`）和带类型注解的同步/异步 Python 库（`TlsExtractor`、`extract_url`、`extract_urls`）使用。

> [!NOTE]
> **零 API 密钥，零云端提取服务。** 网页由本机直接或通过你自行配置的代理抓取，不依赖任何第三方云端提取 API。当该次调用中任意页面的**最终返回错误**是完整接收的源站 HTTP 4xx/5xx 错误且格式化为 `HTTP <code> from origin: ...`（含 WAF 与 CAPTCHA 验证）时，Hermes 会匹配 `is_origin_http_error`，**不会**对该次调用触发一次性 keyless rescue。反之，当 `web:` 下的 `keyless_rescue` 与 `keyless_fallback` 均启用时（两者默认均为 `true`），若提供方抛出异常（含调度超时），**或者**该次调用分发给提供方的所有未缓存 URL（经 Hermes 磁盘缓存查找之后）均以**非源站错误**结束（批次最终错误中不含 `HTTP <code> from origin:`——例如超时、传输/连接失败、大小/二进制中止，或 `enable_pdf: false` 时遇到 HTTP 200 PDF 等本地提取错误），Hermes 便会触发一次性 keyless rescue。如需在所有失败场景下都保持严格本地提取，请在 `~/.hermes/config.yaml` 的 `web:` 下嵌套设置 `keyless_rescue: false`（或 `keyless_fallback: false`；任一共享配置都会**同时关闭 `web_extract` 与 `web_search` 的一次性 keyless rescue**）。

> [!TIP]
> **让 AI 编程助手代劳配置。** 将 [`AGENTS.md`](AGENTS.md) 交给任意 AI 编程助手，即可按分步手册完成安装、配置与故障排查。

## ✨ 核心特性

| 特性 | 说明 |
|---|---|
| 🧬 **真实 TLS JA4 / H2 / H3 指纹** | 进程内 `curl_cffi` 引擎支持 **49 个浏览器目标**（滚动别名 `chrome` → `chrome154`、`firefox` → `firefox160`、`safari` → `safari270`、`edge`、`tor`），另支持可选的外部 `curl-impersonate` 二进制适配器与一致的 Client Hints 及导航请求头 |
| ⚡ **真异步批量并发** | 按事件循环池化 `AsyncSession`（TLS 会话复用 + HTTP/2 多路复用），全局 `max_concurrency=8` 与单主机 `max_per_host=2` 双层限流，在途请求 single-flight 去重与条件缓存 `ETag` / `Last-Modified`（`304 Not Modified`；当 `bypass_cache=True` 或存在敏感请求头时两者均会跳过），以及线程池卸载解析 |
| 🪜 **自适应升级与代理回退** | 可重试的 `soft_block`（带封禁/厂商特征的 WAF/拒绝访问响应 `403`/`406`/`418`/`503`；若无 WAF 厂商特征，仅基于正文的拒绝访问匹配仅适用于 `< 16 KiB` 响应体——在 `>= 16 KiB` 时，`503` 仍会与 `502`/`504` 一样作为临时 `origin_error` 重试，而无 WAF 厂商特征的 `403`/`406`/`418` 归为不可重试的 `origin_error`）、`rate_limit`（`429`）、临时 `origin_error`（`502`/`503`/`504`）及临时传输错误会沿 `escalation_profiles`（`chrome` → `firefox` → `safari` → `chrome136`；默认 `max_retries=2` 执行最多 3 次尝试 `chrome` → `firefox` → `safari`，当 `max_retries >= 3` 或前序目标被去重时才会触及 `chrome136`）轮换按 `(profile, proxy, ...)` 键控的池化会话，并配合每次尝试独立的隔离 `_ScopedCookieJar`。当未设置 `proxy` 且环境中无匹配主机的 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`（`proxy_mode: auto`）时，**直连优先 → `fallback_proxy`** 会在最后一次重试（`attempt == max_retries`，`max_retries >= 1`）时启用 |
| 🚦 **诚实的快速失败挑战识别** | 即时将交互式 `hard_challenge`（`Cloudflare Turnstile`、`DataDome`、`PerimeterX/HUMAN`、`AWS WAF`、`reCAPTCHA`、`hCaptcha`）识别为 `HTTP <code> from origin: ... — use browser tool`，而 Akamai HTTP `403` `Access Denied` 仍作为可重试 `soft_block`；`auth_wall`（`401`/`407`）同样不重试快速失败（`provide authentication credentials` / `configure proxy credentials`） |
| 📄 **多阶段内容提取流水线** | 可选抓取前 GitHub blob URL 快速重写 → 响应分发顺序：先 **PDF**（`pypdf` / 可选 `pymupdf`）→ **结构化**（`JSON`/`YAML`/`XML`/`RSS`/`Atom`/`Markdown`/`plaintext`，经 `charset` 解码）→ **三阶段 HTML**（`charset` + `markupever` HTML5 树 → `trafilatura` → `lxml` + `markdownify` → SPA 水合数据救援：JSON-LD、`__NEXT_DATA__`、`__NUXT__`、OpenGraph） |
| 🎯 **按域名定制 `domain_rules`** | 有序 glob/IDN 规则（首条匹配生效），按主机覆盖 `profile`、`proxy`、`extract_mode`、`headers`、`timeout_s`、`impersonate` 与 `bypass_proxy` |
| 🔒 **逐跳 SSRF 校验与 DNS 固定** | 手动重定向循环（`allow_redirects=False`）校验每一跳 `Location`，并在直连模式下通过 libcurl `RESOLVE` 固定解析后的 IP，防止 DNS 重绑定 |
| 🧩 **原生 Hermes `isolation: host` 插件** | 仅调用 Hermes 公开 API（`plugin.yaml` v2、`kind: backend`、`provides_web_providers: [tls-extract]`），零私有导入、启动延迟导入，完整兼容 `plugins.isolation: host` |
| 📦 **双形态打包** | 既是合规的 Hermes Agent 目录插件（`hermes plugins install ...`），也是独立 Python 包（`pip` / `uv tool install`），含 CLI 与同步/异步 API |

## 🎯 解决什么问题

在不消耗付费提取额度、也不把 URL 泄露给第三方抓取云端的前提下，为 AI 智能体稳定提取现代文档、文章、API 数据与 PDF：

<div align="center">
<img src="assets/before-after.svg" width="720" alt="对比图：普通 HTTP 客户端与付费云端 API 对比 hermes-tls-extract 的真实 TLS 指纹、并行异步提取、SPA/PDF 解析与零 API 密钥">
<br><sub>工作流与效果示意图，非实际截图。</sub>
</div>

| ✅ 解决 | ❌ 不解决 |
|---|---|
| 普通 `httpx` / `requests` / `urllib` 因 TLS/HTTP2 指纹不符触发的软封禁 | 不破解、不绕过交互式 CAPTCHA、Cloudflare Turnstile、DataDome 或 PerimeterX 验证 |
| 批量提取时的串行瓶颈（`max_concurrency=8`、`max_per_host=2`） | 不执行客户端 JS，无法渲染不含 SSR HTML、JSON-LD、`__NEXT_DATA__` 或 `__NUXT__` 的纯 CSR 应用 |
| Next.js / Nuxt / JSON-LD 页面在无头浏览器之外 HTML 正文稀疏的问题 | 不登录需要账号认证、私有 Cookie 或付费墙保护的站点 |
| PDF 链接、乱码编码、RSS/Atom、JSON/YAML/XML 与杂乱 HTML 样板 | 需要交互式 JS 时不替代真实浏览器工具（快速失败并清晰移交） |
| 付费云端提取费用以及源站 4xx/5xx 时的私有 URL 泄露风险 | 不提供网页*搜索*能力（请在 Hermes 中搭配任意 `web.search_backend`） |

## 🚀 安装

<table>
<tr><td width="260"><img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"><br><sub><b>推荐：</b>作为 Hermes Agent 插件安装并配置</sub></td><td>

```bash
hermes plugins install https://github.com/nazavod777/hermes-tls-extract
hermes tls-extract setup --dry-run
hermes tls-extract setup --write-hermes
```

</td></tr>
<tr><td width="260"><img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes 配置"><br><sub>在 <code>~/.hermes/config.yaml</code> 中按能力拆分（保留任意 <code>web.search_backend</code>）</sub></td><td>

```yaml
web:
  search_backend: searxng        # 或 brave-free、ddgs、tavily、perplexity、exa、nous
  extract_backend: tls-extract
  keyless_rescue: false          # 可选：同时关闭 web_extract 与 web_search 的 keyless rescue

plugins:
  entries:
    hermes-tls-extract:
      settings:
        profile: chrome
        max_concurrency: 8
        max_per_host: 2
```

</td></tr>
<tr><td width="260"><img src="assets/c-python.svg" height="20" align="absmiddle" alt="本地开发安装"><br><sub>本地克隆 / 开发安装（可选 <code>fast-pdf</code> 启用 PyMuPDF）</sub></td><td>

```bash
git clone https://github.com/nazavod777/hermes-tls-extract.git
cd hermes-tls-extract
pip install -e ".[dev]"
pip install -e ".[fast-pdf]"     # 可选：启用 PyMuPDF 加速 PDF 解析
```

</td></tr>
<tr><td width="260"><img src="assets/c-python.svg" height="20" align="absmiddle" alt="独立 CLI"><br><sub>通过 <code>uv tool</code> 或 <code>pip</code> 安装独立 CLI</sub></td><td>

```bash
uv tool install git+https://github.com/nazavod777/hermes-tls-extract.git
# 或：
pip install git+https://github.com/nazavod777/hermes-tls-extract.git
```

</td></tr>
</table>

### 📋 环境要求

- <img src="assets/c-python.svg" height="20" align="absmiddle" alt="Python"> **Python 3.11+**（已在 3.11、3.12 与 3.13 上验证）
- <img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"> **Hermes Agent `>=0.20`**（仅插件模式需要；独立 CLI 与 Python 库无需安装 Hermes）
- 核心依赖（自动安装）：`curl-cffi>=0.14`、`trafilatura>=2.0`、`lxml>=5.0`、`markdownify>=1.2.0`、`pypdf>=5.0`、`charset-normalizer>=3.0`、`pyyaml>=6.0`、`markupever>=0.5.0`、`ada-url>=4.0`
- 可选组件：外部 `curl-impersonate` 二进制（`HERMES_TLS_EXTRACT_CURL_BIN` 或 `AGENT_HTTP_IMPERSONATE_BIN`）与 `pymupdf>=1.24`（`[fast-pdf]`）
- <img src="assets/c-linux.svg" height="20" align="absmiddle" alt="Linux"> <img src="assets/c-macos.svg" height="20" align="absmiddle" alt="macOS"> <img src="assets/c-windows.svg" height="20" align="absmiddle" alt="Windows"> 通过 `curl_cffi` wheels 跨平台支持

## ⚙️ 工作原理

```mermaid
flowchart LR
    U["Hermes web_extract / CLI / Python API"] --> S["调度器 (max_concurrency=8, per_host=2, single-flight)"]
    S --> P["策略与 SSRF (逐跳校验, 直连模式 DNS RESOLVE 固定)"]
    P --> T["TLS 传输 (curl_cffi 49 个配置 / curl-impersonate)"]
    T -->|"可重试封禁 / 502-504 / 临时错误"| E["指纹升级 (最多 max_retries+1 次尝试; 末次启用 fallback_proxy)"]
    E --> T
    T -->|"Turnstile / DataDome / PerimeterX / AWS WAF / reCAPTCHA / hCaptcha"| H["快速失败: HTTP code from origin (use browser tool)"]
    T -->|"auth_wall 401 / 407"| A["快速失败: provide auth / proxy credentials"]
    T -->|"200 OK"| X["提取器 (PDF -> charset+结构化 -> charset+markupever+三阶段 HTML/SPA)"]
    X --> R["纯净 Markdown + ExtractMetadata"]
```

1. **调度与去重** — `FetchScheduler` 执行 `max_concurrency=8` 与 `max_per_host=2` 双层限流与礼貌抖动，合并并发重复 URL（single-flight），并基于内存条件缓存（`cache_ttl_s=60.0`、`cache_max_entries=128`）附带 `If-None-Match` / `If-Modified-Since` 请求头；当 `bypass_cache=True` 或存在敏感请求头时，single-flight 去重与条件缓存均会跳过。
2. **安全校验与 DNS 固定** — `policy.py` 在初始 URL 与每一跳重定向（`max_redirects=10`）上拦截非法协议、URL 内嵌凭据、本地域名及私有/元数据 IP。在**直连模式**（无代理）下，解析得到的 A/AAAA 地址经校验后通过 libcurl `RESOLVE` 固定；经代理访问时将跳过本地 SSRF DNS 固定（HTTP/HTTPS 代理与 `socks5h://` 在代理端解析主机名，而 `socks5://` 在连接代理前于本地解析——建议优先使用 `socks5h://`）。
3. **浏览器 TLS 抓取** — `CurlCffiTransport` 按事件循环复用池化的 `AsyncSession` 连接，并发送一致的浏览器请求头与 Client Hints（`CurlImpersonateTransport` 作为可选二进制传输后端）。仅对非错误（`status < 400`）的非文本/非 PDF 二进制流在响应头或魔数识别后提前中止，确保 `4xx`/`5xx` 错误与挑战响应仍进入封禁分类器。
4. **自适应升级或快速失败** — 可重试的 `soft_block`（带封禁/厂商特征的 WAF/拒绝访问响应 `403`/`406`/`418`/`503`，含 Akamai `403` `Access Denied`；若无 WAF 厂商特征，仅基于正文的拒绝访问匹配仅适用于 `< 16 KiB` 响应体——在 `>= 16 KiB` 时，`503` 仍会与 `502`/`504` 一样作为临时 `origin_error` 重试，而无 WAF 厂商特征的 `403`/`406`/`418` 归为不可重试的 `origin_error`）、`rate_limit`（`429`）、临时 `origin_error`（`502`/`503`/`504`）及临时传输错误会沿 `escalation_profiles`（`firefox`、`safari`、`chrome136`）轮换按 `(profile, proxy, ...)` 键控的池化会话，且每次尝试使用独立的隔离 `_ScopedCookieJar`（Cookie 绝不跨重试或跨 URL 保留）。默认 `max_retries=2` 最多执行 3 次尝试（`chrome` → `firefox` → `safari`）；仅在 `max_retries >= 3` 或前序目标被去重时触及 `chrome136`。当无主代理生效（`proxy_mode: auto` 下未设置 `proxy` 且无匹配的环境变量代理）时，`fallback_proxy` 在最后一次重试（`attempt == max_retries`，`max_retries >= 1`）时启用。硬性交互挑战立即返回 `HTTP <code> from origin: ... — use browser tool`，`auth_wall`（`401`/`407`）则快速失败并返回 `provide authentication credentials` / `configure proxy credentials`。
5. **事件循环外提取** — 在可选的抓取前 GitHub blob URL 快速重写之后，CPU 密集型解析卸载到受限线程池并按以下顺序分发：先 **PDF**（`pypdf` / 可选 `pymupdf`）→ **结构化**（`JSON`/`YAML`/`XML`/`RSS`/`Atom`/`Markdown`/`plaintext`，经 `charset` 解码）→ **三阶段 HTML**（经 `charset` 解码 + `markupever` HTML5 树 → `trafilatura` → `lxml` + `markdownify` → SPA 水合数据救援：JSON-LD、`__NEXT_DATA__`、`__NUXT__`、OpenGraph）。
6. **标准契约输出** — `ExtractResult.to_hermes_dict()` 输出 `url`（重定向后的最终 URL）、`title`、`content`、`raw_content`、`metadata`（含 `sourceURL`、`finalURL`、`statusCode`、`profile`、`httpVersion`、`elapsedMs`、`extractionMethod`、`retryCount`、`proxyUsed` 等），且仅在失败时包含 `error`。

<a id="configuration--tweaks"></a>
## 🎛️ 配置与调优

全部 31 个 `ExtractConfig` 字段、8 个 `DomainRule` 字段及全部环境变量完整文档见：[`docs/configuration.md`](docs/configuration.md)。

**优先级（从高到低）：**

```text
overrides > env (HERMES_TLS_EXTRACT_*) > plugin_settings > YAML (~/.config/hermes-tls-extract/config.yaml) > defaults
```

### 核心默认值（`tls_extract/models.py`）

下表汇总最常用的 21 项配置；全部 31 个 `ExtractConfig` 字段、8 个 `DomainRule` 字段及 32 个环境变量的 1:1 完整参考见 [`docs/configuration.md`](docs/configuration.md)。

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `profile` | `chrome` | 主浏览器别名（`chrome` → `chrome154`、`firefox` → `firefox160`、`safari` → `safari270`） |
| `escalation_profiles` | `[firefox, safari, chrome136]` | 可重试软封禁时依次尝试的备选指纹 |
| `transport` | `auto` | `auto`、`curl_cffi` 或 `curl_impersonate` |
| `http3` | `false` | 当构建支持时启用 HTTP/3 协商 |
| `max_concurrency` | `8` | 全局最大并发抓取数 |
| `max_per_host` | `2` | 单主机最大并发请求数 |
| `connect_timeout_s` | `10.0` | TCP/TLS 连接超时（秒） |
| `read_timeout_s` | `20.0` | 响应读取超时（秒） |
| `total_timeout_s` | `30.0` | 单请求端到端总超时（秒） |
| `max_redirects` | `10` | 经 SSRF 校验的最大重定向跳数 |
| `max_retries` | `2` | 临时故障或软封禁的最大重试次数 |
| `max_html_bytes` | `5242880` (5 MiB) | HTML/文本响应体最大字节数 |
| `max_pdf_bytes` | `15728640` (15 MiB) | PDF 响应体最大字节数 |
| `proxy_mode` | `auto` | `auto`、`direct` 或 `env` |
| `extract_mode` | `auto` | `auto`、`article`、`full` 或 `raw` |
| `accept_language` | `en-US,en;q=0.9` | 默认 `Accept-Language` 请求头 |
| `enable_spa_rescue` | `true` | 从 JSON-LD、`__NEXT_DATA__`、`__NUXT__`、OpenGraph 恢复正文 |
| `enable_pdf` | `true` | 按页提取 PDF 文本 |
| `enable_site_fast_paths` | `true` | 受支持公开站点的抓取前 URL 快速通道（如 GitHub blob → raw；在 `raw` 模式下禁用） |
| `cache_ttl_s` | `60.0` | 内存条件缓存 `ETag`/`Last-Modified` 有效期（秒） |
| `cache_max_entries` | `128` | 条件缓存最大条目数 |

### 示例：`direct-first + fallback_proxy` 与 `domain_rules`

写入 `~/.config/hermes-tls-extract/config.yaml`（推荐使用 `socks5h://` 让 DNS 在代理端解析；以下仅使用占位域名）：

```yaml
profile: chrome
escalation_profiles:
  - firefox
  - safari
  - chrome136
max_concurrency: 8
max_per_host: 2

# 在 `proxy_mode: auto` 下，直连优先要求未设置 `proxy` 且环境中无匹配主机的
# `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` 代理变量。
# `fallback_proxy` 在最后一次重试（`attempt == max_retries`，`max_retries >= 1`）时启用，
# 仅在先前直连尝试因可重试软封禁、限流、502/503/504 或临时传输错误失败后触发。
proxy_mode: auto
fallback_proxy: socks5h://proxy.example:1080

domain_rules:
  - pattern: "docs.example.com"
    profile: firefox
    extract_mode: full
    headers:
      Accept-Language: "en-US,en;q=0.9"
  - pattern: "*.example.org"
    proxy: http://proxy.example:8080
    timeout_s: 45.0
  - pattern: "direct.example.net"
    bypass_proxy: true
    impersonate: true
```

## 🧰 CLI 与 Python API

支持 `hermes tls-extract <子命令>`（Hermes 内）、`hermes-tls-extract <子命令>`（独立安装）或 `python -m tls_extract <子命令>`（`hermes tls-extract` 仅在 Hermes 进程内加载 CLI 钩子时注册；在 `plugins.isolation: host` 下 Hermes 会跳过 `register_cli_command`，请改用 `hermes-tls-extract <子命令>` 或 `python -m tls_extract <子命令>`）：

```bash
# 检查运行环境、依赖、配置及实时 JA4/Akamai HTTP/2 指纹
hermes-tls-extract doctor --live --json

# 列出可用 TLS 指纹（支持按 chrome、firefox、safari、edge、tor 过滤）
hermes-tls-extract profiles --family chrome

# 并发提取一个或多个 URL（支持 JSON/Markdown 及 --out / --mode / --header）
hermes-tls-extract fetch --mode auto --json https://example.com https://arxiv.org/pdf/1706.03762

# 预览或原子写入 Hermes 与独立 YAML 配置
hermes-tls-extract setup --dry-run
hermes-tls-extract setup --write-hermes
hermes-tls-extract setup --write-standalone --fallback-proxy socks5h://proxy.example:1080

# 对多轮并发提取执行基准测试
hermes-tls-extract bench --runs 3 --json https://example.com https://www.python.org/downloads/
```

### 同步与异步 Python API

```python
import asyncio
from tls_extract import (
    DomainRule,
    ExtractConfig,
    TlsExtractor,
    extract_url,
    extract_urls,
)

# 同步快捷函数（在无运行中事件循环时使用）
config = ExtractConfig(
    profile="chrome",
    max_concurrency=8,
    max_per_host=2,
    fallback_proxy="socks5h://proxy.example:1080",
    domain_rules=(DomainRule(pattern="*.example.com", extract_mode="full"),),
)
single = extract_url("https://example.com", config=config)
batch = extract_urls(["https://example.com", "https://httpbin.org/json"], config=config)
print(single.title, single.metadata.extraction_method if single.metadata else "")

# 异步池化提取器（推荐用于服务端与高并发批量任务）
async def main() -> None:
    async with TlsExtractor(config=config) as extractor:
        results = await extractor.extract_many(
            ["https://example.com", "https://www.python.org/downloads/"],
            mode="auto",
        )
        for item in results:
            print(item.url, len(item.content), item.error)

asyncio.run(main())
```

## 🔐 安全模型

完整威胁模型与隔离设计见：[`docs/architecture.md`](docs/architecture.md)。

- **逐跳 SSRF 校验与直连模式 DNS 固定** — `allow_redirects=False` 校验初始 URL 与每一跳重定向（仅允许 `http`/`https`，拒绝 URL userinfo、回环地址、RFC1918、CGNAT `100.64/10`、链路本地/云元数据地址、未指定/组播/保留网段及 `.local`/`.internal`/`.lan`）。非常规 POSIX `inet_aton` IPv4 表示法（八进制/十六进制/十进制/缩写）会在 SSRF 校验前先标准化（拦截私有/保留目标，放行公网目标）。IPv4 映射 IPv6（`::ffff:0:0/96`）、IPv4 兼容 IPv6（`::/96`）与熟知 NAT64（`64:ff9b::/96`）地址会检查其内嵌的 IPv4 地址（非公网则拦截、公网则放行），而本地用途 NAT64（`64:ff9b:1::/48`）一律拦截。在**直连模式**（无代理）下，校验过的 A/AAAA 地址通过 libcurl `RESOLVE` 固定，同时保留 SNI 与 TLS 证书校验；经代理访问时将跳过本地 SSRF DNS 固定（HTTP/HTTPS 代理与 `socks5h://` 在代理端解析主机名，而 `socks5://` 在连接代理前于本地解析——建议优先使用 `socks5h://`）。
- **凭据与敏感信息脱敏** — 代理凭据与敏感请求头（`Authorization`、`Cookie`、API 密钥、Bearer 令牌）在日志、错误信息、`safe_config_summary()` 与 `doctor` 输出中一律脱敏。
- **单次尝试 Cookie 隔离与跨域清洗** — 每次尝试使用独立的全新 `_ScopedCookieJar`（仅在该次尝试的重定向链内共享，绝不跨重试或跨 URL 保留）；跨域重定向时自动清除敏感请求头。
- **本地 MITM 代理与 CA 环境清洗（`sanitize_env_for_external`）** — 针对外部主机仅清理本地 `agy-region-fixer` MITM 代理/CA 环境变量（以及与 `agy-region-fixer` CA 文件配对的回环代理环境变量），避免破坏浏览器 TLS 指纹；同时保留 `googleapis.com`，且不改动正常的外部代理及其他自定义 CA 文件。
- **Hermes `plugins.isolation: host` 与 `safe` 扫描合规** — 运行时提取（`hermes_provider.py`）仅导入 6 个可选的 Hermes 公开 API（`agent.web_search_provider`、`agent.secret_scope`、`agent.estop:check_paused`、`agent.redact:redact_sensitive_text`、`hermes_cli.config`、`tools.url_safety:is_safe_url`），导入阶段与 `is_available()` 零网络请求，满足安装安全扫描要求。
- **默认禁止私有 URL** — 在 Hermes `web_extract` 提供方（`TlsExtractProvider`）内部无条件强制 `allow_private_urls=False`。CLI `fetch` 与 `bench` 会通过 `load_config()` 加载其他 YAML/env 设置，但忽略 config/env 中的 `allow_private_urls`，需显式传入 `--allow-private`。`doctor --live` 调用 `load_config()`（默认 `False`，遵循 YAML / `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS`）。Python API（`TlsExtractor()` / `extract_url()` / `extract_urls()`）默认使用 `ExtractConfig()`（`allow_private_urls=False`），不会自动加载 YAML 或 `HERMES_TLS_EXTRACT_*` 设置（请传入 `config=load_config()` 或显式传入 `ExtractConfig(allow_private_urls=True)`）；在默认 `proxy_mode="auto"` 下，运行时请求仍会检查清洗后的环境代理变量 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`（可为 `extract_url()` / `extract_urls()` / `TlsExtractor` 传入 `config=ExtractConfig(proxy_mode="direct")`，或使用 `TlsExtractor(env={})` 禁用环境代理查找；`env={}` 仅由 `TlsExtractor` 接受，同步辅助函数不接受）。

## 🩺 诊断与排查

```bash
hermes-tls-extract doctor                    # 离线检查：Python、curl_cffi、依赖、配置与插件清单
hermes-tls-extract doctor --live --json      # 在线探测 https://tls.peet.ws/api/all 的 TLS 指纹
hermes-tls-extract profiles --family chrome  # 查看 Chrome 可用目标与 curl-impersonate 映射
hermes-tls-extract bench --runs 3 --json https://example.com https://httpbin.org/json
```

**常见排查建议：**
- **可重试封禁与临时错误（带特征的 `soft_block` `403`/`406`/`418`/`503`、`rate_limit` `429`、临时 `origin_error` `502`/`503`/`504`）：** 确认 `escalation_profiles` 包含其他浏览器家族（`firefox`、`safari`），检查 `metadata.retryCount` / `metadata.profile`，或配置 `domain_rules` / `fallback_proxy`（无 WAF 厂商特征时，仅基于正文的拒绝访问 `soft_block` 匹配仅适用于 `< 16 KiB` 响应体；在 `>= 16 KiB` 时，`503` 仍会与 `502`/`504` 一样作为临时 `origin_error` 重试，而无 WAF 厂商特征的 `403`/`406`/`418` 归为不可重试的 `origin_error`）。
- **硬挑战（`HTTP 403 from origin: ... — use browser tool`）：** 不要提高 `max_retries` 或循环重试，请直接移交浏览器工具（`browser_navigate` / Camofox）。
- **SPA/文档页面内容过少：** 确认 `enable_spa_rescue: true`，并尝试 `--mode full` 以优先使用 `lxml` + `markdownify`。
- **TLS 指纹异常：** 检查 `doctor` 输出中的 `HTTPS_PROXY` / `SSL_CERT_FILE` / `CURL_CA_BUNDLE` 环境变量，确认 `curl_cffi` 版本与 `profile` 目标。

## ⚠️ 局限性

- **不支持绕过 CAPTCHA 或交互式挑战** — 交互式 `hard_challenge`（`Cloudflare Turnstile`、`DataDome`、`PerimeterX/HUMAN`、`AWS WAF`、`reCAPTCHA`、`hCaptcha`）会快速失败并返回 `HTTP <code> from origin: ... — use browser tool`；Akamai HTTP `403` `Access Denied` 仍作为可重试 `soft_block`；`auth_wall`（`401`/`407`）则快速失败并提示提供认证或代理凭据。
- **不执行 JavaScript** — 无 SSR HTML、JSON-LD、`__NEXT_DATA__`、`__NUXT__` 或 OpenGraph 元数据的纯 CSR 页面需交给浏览器渲染。
- **不支持登录会话** — 需要账号认证、付费墙或交互登录的站点不在支持范围内。
- **HTTP/3 可用性** — `http3: true` 不仅要求所安装的 `curl_cffi` / `libcurl`（或 `curl-impersonate` 二进制）具备 QUIC/ngtcp2 支持，**而且**仅在直连（无代理）、启用浏览器指纹模拟（`impersonate=True`）且使用支持 HTTP/3 的配置（`profile.supports_http3`，如 Chrome/Firefox/Safari/Edge，而非 `tor`）时生效。
- **私有 / 回环 URL** — 在 Hermes `web_extract` 提供方（`TlsExtractProvider`）内部无条件强制 `allow_private_urls=False`。CLI `fetch` 与 `bench` 会通过 `load_config()` 加载其他 YAML/env 设置，但忽略 config/env 中的 `allow_private_urls`，需显式传入 `--allow-private`。`doctor --live` 调用 `load_config()`（默认 `False`，遵循 YAML / `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS`）。Python API（`TlsExtractor()` / `extract_url()` / `extract_urls()`）默认使用 `ExtractConfig()`（`allow_private_urls=False`），不会自动加载 YAML 或 `HERMES_TLS_EXTRACT_*` 设置（请显式传入 `config=load_config()` 或 `ExtractConfig(allow_private_urls=True)`）；在默认 `proxy_mode="auto"` 下，运行时请求仍会检查清洗后的环境代理变量 `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`（可为 `extract_url()` / `extract_urls()` / `TlsExtractor` 传入 `config=ExtractConfig(proxy_mode="direct")`，或使用 `TlsExtractor(env={})` 禁用环境代理查找；`env={}` 仅由 `TlsExtractor` 接受，同步辅助函数不接受）。
- **二进制响应提前中止** — 仅对非错误（`status < 400`）且属于已识别二进制光栅图像/媒体/压缩包/可执行文件 MIME 类型（如 PNG/JPEG/GIF/WebP/BMP/TIFF/AVIF/ICO、`video/*`、`audio/*`、压缩包、以及魔数非 PDF 的 `application/octet-stream`）的响应在响应头或魔数识别后立即中止，确保 `4xx`/`5xx` 错误与挑战响应仍进入封禁分类器。

## ✅ 测试状态

离线测试套件默认完全离线运行（`pyproject.toml` 中 `addopts = "-m 'not live'"`）：

```bash
ruff check __init__.py tls_extract tests && pytest
```

- **离线套件：** 14 个测试模块共 **3,130+ 项通过的离线测试**（含 `tests/test_docs_assets.py`，另有 3 项因平台或可选依赖跳过），覆盖配置优先级与脱敏、SSRF/DNS 固定/挑战分类、浏览器指纹配置、池化与 `curl-impersonate` 传输、调度器/single-flight/条件缓存、HTML/SPA/PDF/结构化提取器、流水线并发与取消、Hermes 提供方契约、CLI 命令、插件准入/隔离/扫描审计及文档资源一致性。
- **可选在线套件（`pytest -m live`，在 Python `3.11.18` + `curl_cffi 0.17.1` 上 `7/7` 通过）：**

| 检查项 | 结果 |
|---|---|
| `chrome` (`chrome154`) | HTTP/2 · JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99` · Akamai H2 `52d84b11737d980aef856699f885ca86`（`175.45 ms`） |
| `firefox` (`firefox160`) | HTTP/2 · JA4 `t13d1517h2_8daaf6152771_3cbfd9057e0d` · Akamai H2 `6ea73faa8fc5aac76bded7bd238f6433` |
| 4-URL 并行批次（`max_concurrency=4`，HTML + JSON + Python 文档 + PDF） | 端到端 `637.74 ms` vs 单次请求延迟之和 `1,079.45 ms`（`4/4` HTTP/2） |

- **独立 CLI 基准检查（`hermes-tls-extract bench --runs 3 --json`，3 个 URL：HTML + JSON + PDF，共 9 次请求）：** `9/9` 成功 · 总耗时 `995.78 ms` · `9.04 URLs/s` · 中位延迟 `238.38 ms`。

## 🗂️ 仓库结构

| | 路径 | 内容 |
|:---:|---|---|
| 🧩 | `plugin.yaml` | Hermes Agent 插件清单 v2（`kind: backend`，`provides_web_providers: [tls-extract]`） |
| 🔌 | `__init__.py` | Hermes 入口 `register(ctx)`、卸载清理与延迟公共导出 |
| 📦 | `pyproject.toml` | 包元数据、依赖、可选 `[fast-pdf]` / `[dev]`、CLI 入口、pytest 与 ruff 配置 |
| 📄 | [`LICENSE`](LICENSE) | MIT 许可证 |
| 📋 | [`CHANGELOG.md`](CHANGELOG.md) | 版本变更记录（Keep a Changelog 格式） |
| 🤝 | [`CONTRIBUTING.md`](CONTRIBUTING.md) | 开发环境配置、验证门禁与贡献者准则 |
| 🛡️ | [`SECURITY.md`](SECURITY.md) | 漏洞报告政策与威胁模型 |
| 🤖 | [`AGENTS.md`](AGENTS.md) | 面向 AI 编程助手的操作手册与硬性护栏 |
| 📖 | `README.md` / `README.ru.md` / `README.zh.md` | 英文、俄文与简体中文文档 |
| 🎨 | `assets/` | 自定义 SVG 头图、前后对比图、徽章、行内芯片与页脚图标 |
| 📚 | [`docs/architecture.md`](docs/architecture.md) | 架构设计、流水线阶段、安全模型与 Hermes 主机隔离 |
| 🎛️ | [`docs/configuration.md`](docs/configuration.md) | `ExtractConfig`、`DomainRule`、环境变量与代理回退完整参考 |
| ⚙️ | `tls_extract/` | `models.py`、`config.py`、`policy.py`、`profiles.py`、`transport.py`、`scheduler.py`、`pipeline.py`、`hermes_provider.py`、`cli.py`、`__init__.py`、`__main__.py` |
| 📄 | `tls_extract/extractors/` | `charset.py`、`html.py`、`pdf.py`、`structured.py`、`__init__.py` |
| 🧪 | `tests/` | 离线单元/契约/加固测试（含 `test_plugin_contract.py`、`test_hardening.py`、`test_docs_assets.py`）与可选 `tests/live/test_live_fingerprint.py` |
| 🔁 | `.github/workflows/ci.yml` | GitHub Actions 测试矩阵（Linux / macOS / Windows × Python 3.11 / 3.12 / 3.13） |

## 🤝 致谢

| 角色 | 成员 |
|---|---|
| 👤 **作者与维护者** | [**nazavod777**](https://github.com/nazavod777) |
| 🤖 **借助 AI 工具构建** | <img src="assets/c-gemini.svg" height="20" align="absmiddle" alt="Gemini"> (Google) · <img src="assets/c-codex.svg" height="20" align="absmiddle" alt="Codex CLI"> (OpenAI) · <img src="assets/c-t3code.svg" height="20" align="absmiddle" alt="T3 Code"> (终端) |

上述 AI 工具作为开发辅助参与构建——感谢各自的研发团队。设计决策、代码审查与最终责任归作者所有。

## 📄 许可证

[MIT](LICENSE)

---

<div align="center"><sub>喜欢这个项目？请作者喝杯咖啡 ☕</sub></div>

<div align="center">

<a href="https://nazavod.dev"><img src="assets/site.svg" height="28" alt="nazavod.dev"></a> <a href="https://t.me/bio_nazavod"><img src="assets/telegram.svg" height="28" alt="Telegram"></a> <a href="https://github.com/nazavod777"><img src="assets/github.svg" height="28" alt="GitHub"></a> <a href="https://x.com/nazavod777"><img src="assets/x.svg" height="28" alt="X"></a> <a href="https://antidrain.me"><img src="assets/antidrain.svg" height="28" alt="AntiDrain"></a>

<br><br>
<a href="https://nazavod.dev/coffee/"><img src="assets/coffee.svg" width="300" height="54" alt="Buy me a coffee"></a>

</div>
