<div align="center">

<img src="assets/hero.svg" width="800" alt="Terminal showing hermes tls-extract doctor --live verifying JA4 and Akamai HTTP/2 fingerprints, followed by a parallel 4-URL web_extract batch completing in 637.74 ms"><br><br>

<img src="assets/b-hermes.svg" height="28" alt="Hermes Plugin"> <img src="assets/b-python.svg" height="28" alt="Python 3.11+"> <img src="assets/b-tls.svg" height="28" alt="TLS JA4 / H2 / H3"> <img src="assets/b-async.svg" height="28" alt="Parallel Async"><br>
<img src="assets/b-spa-pdf.svg" height="28" alt="SPA + PDF"> <img src="assets/b-zero-keys.svg" height="28" alt="Zero API Keys"> <img src="assets/b-mit.svg" height="28" alt="MIT License"><br><br>

<a href="README.md">🇬🇧 English</a> · <a href="README.ru.md">🇷🇺 Русский</a> · <a href="README.zh.md">🇨🇳 中文</a><br><br>

[![CI](https://github.com/nazavod777/hermes-tls-extract/actions/workflows/ci.yml/badge.svg)](https://github.com/nazavod777/hermes-tls-extract/actions/workflows/ci.yml)

</div>

# 🛡️ hermes-tls-extract

> **Local TLS/HTTP2/HTTP3 browser-impersonating `web_extract` backend** — native <img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"> plugin, standalone <img src="assets/c-python.svg" height="20" align="absmiddle" alt="Python"> CLI, and sync/async library with real <img src="assets/c-chrome.svg" height="20" align="absmiddle" alt="Chrome"> <img src="assets/c-firefox.svg" height="20" align="absmiddle" alt="Firefox"> <img src="assets/c-safari.svg" height="20" align="absmiddle" alt="Safari"> fingerprints across <img src="assets/c-linux.svg" height="20" align="absmiddle" alt="Linux"> <img src="assets/c-macos.svg" height="20" align="absmiddle" alt="macOS"> <img src="assets/c-windows.svg" height="20" align="absmiddle" alt="Windows">.

`hermes-tls-extract` replaces paid cloud extractors with a fast, local extraction engine. In Hermes Agent it registers natively as `web.extract_backend: tls-extract` (keeping any `web.search_backend` you prefer) while reusing Hermes's built-in `web_extract` tool contract, disk cache, secret-URL validation, and truncation pipeline. Outside Hermes, it ships as a standalone CLI (`hermes-tls-extract` / `python -m tls_extract`) and a typed sync/async Python library (`TlsExtractor`, `extract_url`, `extract_urls`).

> [!NOTE]
> **Zero API keys, zero cloud extraction services.** Pages are fetched locally without third-party cloud extraction APIs (directly or via your own configured proxy). When the provider's **final returned error** for any page in a call is a completed origin HTTP 4xx/5xx error formatted as `HTTP <code> from origin: ...` (including WAF and CAPTCHA challenges), Hermes matches `is_origin_http_error` and does **not** trigger its one-shot keyless rescue for that call. Conversely, when both `keyless_rescue` and `keyless_fallback` under `web:` are enabled (both default to `true`), Hermes triggers one-shot keyless rescue if the provider raises an exception (including dispatch timeout) **or** every uncached URL dispatched to the provider in that call (after Hermes's disk-cache lookup) finishes with a **non-origin error** (no `HTTP <code> from origin:` among the batch's final errors — e.g., timeouts, transport/connection failures, size/binary aborts, or local extraction errors such as HTTP 200 PDF when `enable_pdf: false`). To keep extraction strictly local-only under all failure modes, nest `keyless_rescue: false` (or `keyless_fallback: false`) under `web:` in `~/.hermes/config.yaml` (either shared setting disables one-shot keyless rescue for **both `web_extract` and `web_search`**).

> [!TIP]
> **Let your coding agent handle setup.** Point any AI coding agent at [`AGENTS.md`](AGENTS.md) for step-by-step installation, configuration, and troubleshooting playbooks.

## ✨ Features

| Feature | What it means |
|---|---|
| 🧬 **Real TLS JA4 / H2 / H3 fingerprints** | In-process `curl_cffi` engine exposing **49 browser targets** (rolling aliases `chrome` → `chrome154`, `firefox` → `firefox160`, `safari` → `safari270`, `edge`, `tor`) plus optional external `curl-impersonate` binary adapter with matching Client Hints and navigation headers |
| ⚡ **True async batch concurrency** | Pooled `AsyncSession` instances per event loop (TLS resumption + HTTP/2 multiplexing), global `max_concurrency=8` and per-host `max_per_host=2` limiters, single-flight in-flight deduplication and conditional `ETag` / `Last-Modified` cache (`304 Not Modified`; both bypassed when `bypass_cache=True` or sensitive request headers are present), and thread-pool-offloaded parsing |
| 🪜 **Adaptive escalation & proxy failover** | Retryable `soft_block` (WAF/access-denied `403`/`406`/`418`/`503` responses with block/vendor markers; without a WAF vendor marker, body-only access-denied matching applies only to bodies `< 16 KiB` — at `>= 16 KiB`, `503` still retries as a transient `origin_error` alongside `502`/`504`, while `403`/`406`/`418` without WAF vendor markers classify as non-retryable `origin_error`), `rate_limit` (`429`), transient `origin_error` (`502`/`503`/`504`), and transient transport errors retry along `escalation_profiles` (`chrome` → `firefox` → `safari` → `chrome136`; default `max_retries=2` runs up to 3 attempts `chrome` → `firefox` → `safari`, reaching `chrome136` at `max_retries >= 3` or after deduplication), rotating through pooled sessions keyed by `(profile, proxy, ...)` with a fresh isolated `_ScopedCookieJar` per attempt. When `proxy` is unset and no ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env proxy matches the host (`proxy_mode: auto`), **direct-first → `fallback_proxy`** activates on the final retry attempt (`attempt == max_retries`, `max_retries >= 1`) |
| 🚦 **Honest fail-fast challenge detection** | Classifies interactive `hard_challenge` pages (`Cloudflare Turnstile`, `DataDome`, `PerimeterX/HUMAN`, `AWS WAF`, `reCAPTCHA`, `hCaptcha`) immediately as `HTTP <code> from origin: ... — use browser tool`, while Akamai HTTP `403` `Access Denied` stays a retryable `soft_block`; `auth_wall` (`401`/`407`) also fails fast without retries (`provide authentication credentials` / `configure proxy credentials`) |
| 📄 **Multi-stage extraction pipeline** | Optional pre-fetch GitHub blob URL fast-path rewrite → response dispatch: **PDF** (`pypdf` / optional `pymupdf`) first → **structured** (`JSON`/`YAML`/`XML`/`RSS`/`Atom`/`Markdown`/`plaintext`, decoded via `charset`) → **3-phase HTML** (`charset` + `markupever` HTML5 tree → `trafilatura` → `lxml` + `markdownify` → SPA hydration rescue: JSON-LD, `__NEXT_DATA__`, `__NUXT__`, OpenGraph) |
| 🎯 **Per-domain `domain_rules`** | Ordered glob/IDN rules (first match wins) overriding `profile`, `proxy`, `extract_mode`, `headers`, `timeout_s`, `impersonate`, and `bypass_proxy` per host |
| 🔒 **Per-hop SSRF & DNS pinning** | Manual redirect loop (`allow_redirects=False`) validates every `Location` hop and pins direct-mode DNS results via libcurl `RESOLVE` to prevent DNS rebinding |
| 🧩 **Native Hermes `isolation: host` plugin** | Uses only public Hermes APIs (`plugin.yaml` v2, `kind: backend`, `provides_web_providers: [tls-extract]`), zero private imports, lazy imports on startup, and clean `plugins.isolation: host` compatibility |
| 📦 **Dual packaging** | Valid Hermes Agent directory plugin (`hermes plugins install ...`) and standalone Python package (`pip` / `uv tool install`) with CLI and sync/async Python API |

## 🎯 What it solves

Fetching modern docs, articles, API payloads, and PDFs reliably from an AI agent without burning paid extractor quotas or leaking URLs to third-party scraping clouds:

<div align="center">
<img src="assets/before-after.svg" width="720" alt="Comparison: standard HTTP clients and paid cloud APIs vs hermes-tls-extract with real TLS fingerprints, parallel async fetching, SPA/PDF extraction, and zero API keys">
<br><sub>Conceptual workflow comparison, not a literal screenshot.</sub>
</div>

| ✅ Solves | ❌ Does not |
|---|---|
| TLS/HTTP2 fingerprint mismatches that trigger soft blocks on plain `httpx` / `requests` / `urllib` | solve or bypass interactive CAPTCHAs, Cloudflare Turnstile, DataDome, or PerimeterX challenges |
| Sequential URL bottlenecks in batch extraction (`max_concurrency=8`, `max_per_host=2`) | render pure client-side JS apps that ship no SSR HTML, JSON-LD, `__NEXT_DATA__`, or `__NUXT__` payload |
| Sparse HTML shells on Next.js / Nuxt / JSON-LD sites without launching a headless browser | authenticate into login-walled, cookie-gated, or paywalled accounts |
| PDF links, broken charsets, RSS/Atom feeds, JSON/YAML/XML, and noisy HTML boilerplate | replace a real browser tool when a site demands interactive JS execution (it fails fast and hands off cleanly) |
| Paid cloud extraction fees and private-URL leakage on origin 4xx/5xx errors | act as a web *search* engine (pair it with any `web.search_backend` in Hermes) |

## 🚀 Installation

<table>
<tr><td width="260"><img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"><br><sub><b>Recommended:</b> install as a Hermes Agent plugin and configure</sub></td><td>

```bash
hermes plugins install https://github.com/nazavod777/hermes-tls-extract
hermes tls-extract setup --dry-run
hermes tls-extract setup --write-hermes
```

</td></tr>
<tr><td width="260"><img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes config"><br><sub>Per-capability split in <code>~/.hermes/config.yaml</code> (keep any <code>web.search_backend</code>)</sub></td><td>

```yaml
web:
  search_backend: searxng        # or brave-free, ddgs, tavily, perplexity, exa, nous
  extract_backend: tls-extract
  keyless_rescue: false          # optional: disables keyless rescue for both web_extract and web_search

plugins:
  entries:
    hermes-tls-extract:
      settings:
        profile: chrome
        max_concurrency: 8
        max_per_host: 2
```

</td></tr>
<tr><td width="260"><img src="assets/c-python.svg" height="20" align="absmiddle" alt="Local dev"><br><sub>Local clone / development install (optional <code>fast-pdf</code> adds PyMuPDF)</sub></td><td>

```bash
git clone https://github.com/nazavod777/hermes-tls-extract.git
cd hermes-tls-extract
pip install -e ".[dev]"
pip install -e ".[fast-pdf]"     # optional: PyMuPDF acceleration for PDFs
```

</td></tr>
<tr><td width="260"><img src="assets/c-python.svg" height="20" align="absmiddle" alt="Standalone CLI"><br><sub>Standalone CLI via <code>uv tool</code> or <code>pip</code></sub></td><td>

```bash
uv tool install git+https://github.com/nazavod777/hermes-tls-extract.git
# or:
pip install git+https://github.com/nazavod777/hermes-tls-extract.git
```

</td></tr>
</table>

### 📋 Requirements

- <img src="assets/c-python.svg" height="20" align="absmiddle" alt="Python"> **Python 3.11+** (tested on 3.11, 3.12, and 3.13)
- <img src="assets/c-hermes.svg" height="20" align="absmiddle" alt="Hermes Agent"> **Hermes Agent `>=0.20`** when running in plugin mode (not required for standalone CLI or library use)
- Core dependencies (installed automatically): `curl-cffi>=0.14`, `trafilatura>=2.0`, `lxml>=5.0`, `markdownify>=1.2.0`, `pypdf>=5.0`, `charset-normalizer>=3.0`, `pyyaml>=6.0`, `markupever>=0.5.0`, `ada-url>=4.0`
- Optional: external `curl-impersonate` binary (`HERMES_TLS_EXTRACT_CURL_BIN` or `AGENT_HTTP_IMPERSONATE_BIN`) and `pymupdf>=1.24` (`[fast-pdf]`)
- <img src="assets/c-linux.svg" height="20" align="absmiddle" alt="Linux"> <img src="assets/c-macos.svg" height="20" align="absmiddle" alt="macOS"> <img src="assets/c-windows.svg" height="20" align="absmiddle" alt="Windows"> cross-platform via `curl_cffi` wheels

## ⚙️ How it works

```mermaid
flowchart LR
    U["Hermes web_extract / CLI / Python API"] --> S["Scheduler (max_concurrency=8, per_host=2, single-flight)"]
    S --> P["Policy and SSRF (per-hop check, direct-mode DNS RESOLVE pin)"]
    P --> T["TLS Transport (curl_cffi 49 profiles / curl-impersonate)"]
    T -->|"retryable block / 502-504 / transient error"| E["Escalation (up to max_retries+1 attempts; fallback_proxy on final retry)"]
    E --> T
    T -->|"Turnstile / DataDome / PerimeterX / AWS WAF / reCAPTCHA / hCaptcha"| H["Fail-fast: HTTP code from origin (use browser tool)"]
    T -->|"auth_wall 401 / 407"| A["Fail-fast: provide auth / proxy credentials"]
    T -->|"200 OK"| X["Extractor (PDF -> charset+structured -> charset+markupever+3-phase HTML/SPA)"]
    X --> R["Clean Markdown + ExtractMetadata"]
```

1. **Schedule & deduplicate** — `FetchScheduler` enforces `max_concurrency=8` and `max_per_host=2` with polite jitter, deduplicates concurrent identical URLs (single-flight), and attaches `If-None-Match` / `If-Modified-Since` validators from the conditional in-memory cache (`cache_ttl_s=60.0`, `cache_max_entries=128`); both single-flight coalescing and conditional caching are bypassed when `bypass_cache=True` or sensitive request headers are present.
2. **Validate & pin** — `policy.py` rejects disallowed schemes, embedded userinfo, local hostnames, and private/metadata IPs on the initial URL and every redirect hop (`max_redirects=10`). In **direct mode** (without a proxy), resolved A/AAAA records are checked and pinned via libcurl `RESOLVE`; through a proxy, local SSRF DNS pinning is skipped (HTTP/HTTPS proxies and `socks5h://` resolve hostnames on the proxy side, whereas `socks5://` resolves locally before connecting to the proxy — prefer `socks5h://`).
3. **Fetch with browser TLS** — `CurlCffiTransport` reuses pooled per-loop `AsyncSession` connections with coherent browser headers and Client Hints (`CurlImpersonateTransport` provides an optional binary backend). Early binary abort closes non-error (`status < 400`) non-text/non-PDF streams immediately upon header or magic-byte inspection so `4xx`/`5xx` error/challenge responses still reach the block classifier.
4. **Escalate or fail fast** — Retryable `soft_block` (WAF/access-denied `403`/`406`/`418`/`503` responses with block/vendor markers, including Akamai `403` `Access Denied`; without a WAF vendor marker, body-only access-denied matching applies only to bodies `< 16 KiB` — at `>= 16 KiB`, `503` still retries as a transient `origin_error` alongside `502`/`504`, while `403`/`406`/`418` without WAF vendor markers classify as non-retryable `origin_error`), `rate_limit` (`429`), transient `origin_error` (`502`/`503`/`504`), and transient transport errors rotate through `escalation_profiles` (`firefox`, `safari`, `chrome136`) using pooled sessions keyed by `(profile, proxy, ...)` with a fresh isolated `_ScopedCookieJar` per attempt (cookies never persist across retries or across URLs). Default `max_retries=2` runs up to 3 attempts (`chrome` → `firefox` → `safari`); `chrome136` is reached when `max_retries >= 3` or when earlier targets are deduplicated. When no primary proxy is active (`proxy` unset and no matching ambient env proxy under `proxy_mode: auto`), `fallback_proxy` runs on the final retry attempt (`attempt == max_retries`, `max_retries >= 1`). Hard interactive challenges fail immediately with `HTTP <code> from origin: ... — use browser tool`, and `auth_wall` (`401`/`407`) fails fast with `provide authentication credentials` / `configure proxy credentials`.
5. **Extract off the event loop** — After an optional pre-fetch GitHub blob URL fast-path rewrite, CPU-bound parsing runs in a bounded worker thread in dispatch order: **PDF** (`pypdf` / optional `pymupdf`) first → **structured** (`JSON`/`YAML`/`XML`/`RSS`/`Atom`/`Markdown`/`plaintext`, decoded via `charset`) → **3-phase HTML** (decoded via `charset` + `markupever` HTML5 tree → `trafilatura` → `lxml` + `markdownify` → SPA hydration rescue: JSON-LD, `__NEXT_DATA__`, `__NUXT__`, OpenGraph).
6. **Return clean contract output** — `ExtractResult.to_hermes_dict()` emits `url` (final post-redirect URL), `title`, `content`, `raw_content`, `metadata` (with `sourceURL`, `finalURL`, `statusCode`, `profile`, `httpVersion`, `elapsedMs`, `extractionMethod`, `retryCount`, `proxyUsed`, etc.), and `error` only on failure.

<a id="configuration--tweaks"></a>
## 🎛️ Configuration & Tweaks

Full reference of all 31 `ExtractConfig` fields, all 8 `DomainRule` fields, and all environment variables: [`docs/configuration.md`](docs/configuration.md).

**Precedence (highest wins):**

```text
overrides > env (HERMES_TLS_EXTRACT_*) > plugin_settings > YAML (~/.config/hermes-tls-extract/config.yaml) > defaults
```

### Key defaults (`tls_extract/models.py`)

Summary of the 21 most commonly tuned options; see [`docs/configuration.md`](docs/configuration.md) for the complete 1:1 reference covering all 31 `ExtractConfig` fields, all 8 `DomainRule` fields, and all 32 environment variables.

| Option | Default | Notes |
|---|---|---|
| `profile` | `chrome` | Primary browser alias (`chrome` → `chrome154`, `firefox` → `firefox160`, `safari` → `safari270`) |
| `escalation_profiles` | `[firefox, safari, chrome136]` | Ordered fallback profiles tried on retryable soft blocks |
| `transport` | `auto` | `auto`, `curl_cffi`, or `curl_impersonate` |
| `http3` | `false` | Opt-in HTTP/3 negotiation when supported by the active build |
| `max_concurrency` | `8` | Global concurrent URL extraction ceiling |
| `max_per_host` | `2` | Per-host concurrent request limit |
| `connect_timeout_s` | `10.0` | TCP/TLS connect timeout (seconds) |
| `read_timeout_s` | `20.0` | Response read timeout (seconds) |
| `total_timeout_s` | `30.0` | End-to-end per-request timeout (seconds) |
| `max_redirects` | `10` | Maximum manual SSRF-checked redirect hops |
| `max_retries` | `2` | Maximum retries on transient failures or soft blocks |
| `max_html_bytes` | `5242880` (5 MiB) | Maximum HTML/text response body size in bytes |
| `max_pdf_bytes` | `15728640` (15 MiB) | Maximum PDF response body size in bytes |
| `proxy_mode` | `auto` | `auto`, `direct`, or `env` |
| `extract_mode` | `auto` | `auto`, `article`, `full`, or `raw` |
| `accept_language` | `en-US,en;q=0.9` | Default `Accept-Language` header |
| `enable_spa_rescue` | `true` | Recover text from JSON-LD, `__NEXT_DATA__`, `__NUXT__`, OpenGraph |
| `enable_pdf` | `true` | Extract page-delimited text from PDF responses |
| `enable_site_fast_paths` | `true` | Pre-fetch URL fast-paths for supported public sites (e.g., GitHub blob → raw; disabled in `raw` mode) |
| `cache_ttl_s` | `60.0` | In-memory conditional `ETag`/`Last-Modified` cache TTL (seconds) |
| `cache_max_entries` | `128` | Maximum entries retained in the conditional cache |

### Example: `direct-first + fallback_proxy` and `domain_rules`

Save to `~/.config/hermes-tls-extract/config.yaml` (use `socks5h://` so DNS resolves on the proxy side; placeholder hosts shown below):

```yaml
profile: chrome
escalation_profiles:
  - firefox
  - safari
  - chrome136
max_concurrency: 8
max_per_host: 2

# With `proxy_mode: auto`, direct-first requires `proxy` unset AND no ambient
# `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env proxy matching the host.
# `fallback_proxy` activates on the final retry attempt (`attempt == max_retries`, `max_retries >= 1`)
# after earlier direct attempts fail on retryable soft blocks, rate limits, 502/503/504, or transient transport errors.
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

## 🧰 CLI & Python API

Invoke as `hermes tls-extract <command>` (inside Hermes), `hermes-tls-extract <command>` (standalone), or `python -m tls_extract <command>` (`hermes tls-extract` is registered when Hermes loads CLI hooks in-process; under `plugins.isolation: host`, Hermes skips `register_cli_command` — use `hermes-tls-extract <command>` or `python -m tls_extract <command>` instead):

```bash
# Inspect runtime, dependencies, config, and live JA4/Akamai HTTP/2 fingerprints
hermes-tls-extract doctor --live --json

# List available TLS profiles (filter by chrome, firefox, safari, edge, tor)
hermes-tls-extract profiles --family chrome

# Fetch one or more URLs concurrently (JSON or Markdown, optional --out / --mode / --header)
hermes-tls-extract fetch --mode auto --json https://example.com https://arxiv.org/pdf/1706.03762

# Preview or atomically write Hermes and standalone YAML configuration
hermes-tls-extract setup --dry-run
hermes-tls-extract setup --write-hermes
hermes-tls-extract setup --write-standalone --fallback-proxy socks5h://proxy.example:1080

# Benchmark repeated concurrent extraction rounds
hermes-tls-extract bench --runs 3 --json https://example.com https://www.python.org/downloads/
```

### Sync & async Python API

```python
import asyncio
from tls_extract import (
    DomainRule,
    ExtractConfig,
    TlsExtractor,
    extract_url,
    extract_urls,
)

# Sync single-URL and batch helpers (outside a running event loop)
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

# Async pooled extractor (recommended for services and high-volume batches)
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

## 🔐 Security model

Full threat model and isolation details: [`docs/architecture.md`](docs/architecture.md).

- **Per-hop SSRF validation & direct-mode DNS pinning** — `allow_redirects=False` validates the initial URL and every redirect target (`http`/`https` only, no userinfo, rejects loopback, RFC1918, CGNAT `100.64/10`, link-local/cloud metadata, unspecified, multicast, reserved, and `.local`/`.internal`/`.lan`). Non-standard POSIX `inet_aton` IPv4 notations (octal/hex/decimal/abbreviated) are normalized before SSRF checks (rejecting private/reserved targets, allowing public ones). IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-compatible IPv6 (`::/96`), and well-known NAT64 (`64:ff9b::/96`) addresses are inspected via their embedded IPv4 address (blocking non-public embedded IPv4, allowing public ones), while local-use NAT64 (`64:ff9b:1::/48`) is blocked unconditionally. In **direct mode** (without a proxy), resolved A/AAAA addresses are checked and pinned via libcurl `RESOLVE` to block DNS rebinding while keeping SNI and TLS certificate checks intact; through a proxy, local SSRF DNS pinning is skipped (HTTP/HTTPS proxies and `socks5h://` resolve hostnames on the proxy side, whereas `socks5://` resolves locally before connecting to the proxy — prefer `socks5h://`).
- **Credential & secret redaction** — Proxy credentials and sensitive headers (`Authorization`, `Cookie`, API keys, bearer tokens) are scrubbed from logs, errors, `safe_config_summary()`, and `doctor` output.
- **Per-attempt cookie isolation & cross-origin hygiene** — Cookies live in a fresh `_ScopedCookieJar` per attempt (shared across that attempt's redirect chain, never persisted across retries or across different URLs). Sensitive headers are stripped automatically on cross-origin redirects.
- **Ambient MITM proxy / CA sanitization (`sanitize_env_for_external`)** — On external hosts, strips local `agy-region-fixer` MITM proxy/CA env vars (and loopback proxy env vars paired with an `agy-region-fixer` CA file) so they do not degrade browser TLS fingerprints, while preserving `googleapis.com` and keeping genuine external proxies and other custom CA files intact.
- **Hermes `plugins.isolation: host` & `safe` scan compliance** — Runtime extraction (`hermes_provider.py`) imports only 6 optional public Hermes APIs (`agent.web_search_provider`, `agent.secret_scope`, `agent.estop:check_paused`, `agent.redact:redact_sensitive_text`, `hermes_cli.config`, `tools.url_safety:is_safe_url`), executes zero network calls during import or `is_available()`, and passes install-time security scanning cleanly.
- **Private URLs blocked by default** — Inside the Hermes `web_extract` provider (`TlsExtractProvider`), private-URL blocking is unconditional (`allow_private_urls` forced to `False`). CLI `fetch` and `bench` load other YAML/env settings via `load_config()` but ignore config/env `allow_private_urls`, requiring explicit `--allow-private`. `doctor --live` calls `load_config()` (defaulting to `False` and honoring YAML / `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS`). The Python API (`TlsExtractor()` / `extract_url()` / `extract_urls()`) defaults to `ExtractConfig()` (`allow_private_urls=False`) without automatically loading YAML or `HERMES_TLS_EXTRACT_*` settings (pass `config=load_config()` to apply them, or `ExtractConfig(allow_private_urls=True)` explicitly); under default `proxy_mode="auto"`, runtime requests still consult sanitized ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env vars (pass `config=ExtractConfig(proxy_mode="direct")` for `extract_url()` / `extract_urls()` / `TlsExtractor`, or `TlsExtractor(env={})`, to disable ambient proxy lookup; `env={}` is accepted by `TlsExtractor`, not the sync helpers).

## 🩺 Diagnostics

```bash
hermes-tls-extract doctor                    # offline check: Python, curl_cffi, deps, config, manifest
hermes-tls-extract doctor --live --json      # live TLS probe against https://tls.peet.ws/api/all
hermes-tls-extract profiles --family chrome  # verify available Chrome targets & curl-impersonate mapping
hermes-tls-extract bench --runs 3 --json https://example.com https://httpbin.org/json
```

**Quick troubleshooting:**
- **Retryable blocks & transient errors (`soft_block` `403`/`406`/`418`/`503` with markers, `rate_limit` `429`, transient `origin_error` `502`/`503`/`504`):** verify `escalation_profiles` includes another browser family (`firefox`, `safari`), inspect `metadata.retryCount` / `metadata.profile`, or add a `domain_rules` entry or `fallback_proxy` (without a WAF vendor marker, body-only access-denied `soft_block` matching applies only to bodies `< 16 KiB`; at `>= 16 KiB`, `503` still retries as a transient `origin_error` alongside `502`/`504`, while `403`/`406`/`418` without WAF vendor markers classify as non-retryable `origin_error`).
- **Hard challenges (`HTTP 403 from origin: ... — use browser tool`):** do not raise `max_retries` or loop retries; hand off the URL to your browser tool (`browser_navigate` / Camofox).
- **Empty or thin HTML on docs/SPAs:** confirm `enable_spa_rescue: true` and try `--mode full` to favor `lxml` + `markdownify`.
- **Unexpected TLS fingerprint:** check `doctor` output for ambient `HTTPS_PROXY` / `SSL_CERT_FILE` / `CURL_CA_BUNDLE` variables, and verify `curl_cffi` version and `profile` target.

## ⚠️ Limitations

- **No CAPTCHA or interactive challenge bypass** — Interactive `hard_challenge` gates (`Cloudflare Turnstile`, `DataDome`, `PerimeterX/HUMAN`, `AWS WAF`, `reCAPTCHA`, `hCaptcha`) fail fast with `HTTP <code> from origin: ... — use browser tool`, while Akamai HTTP `403` `Access Denied` stays a retryable `soft_block` and `auth_wall` (`401`/`407`) fails fast asking for authentication/proxy credentials.
- **No JavaScript execution** — Pure client-side SPAs with no SSR HTML, JSON-LD, `__NEXT_DATA__`, `__NUXT__`, or OpenGraph metadata cannot be rendered without a browser.
- **No authenticated sessions** — Login-walled, paywalled, or interactive portals are out of scope.
- **HTTP/3 availability** — `http3: true` requires QUIC/ngtcp2 support in the installed `curl_cffi` / `libcurl` build (or `curl-impersonate` binary) **and** is enabled only for direct (non-proxied) connections with browser impersonation enabled (`impersonate=True`) and an HTTP/3-capable profile (`profile.supports_http3`, e.g., Chrome/Firefox/Safari/Edge, not `tor`).
- **Private / loopback URLs** — Unconditionally blocked inside the Hermes `web_extract` provider (`TlsExtractProvider`, forcing `allow_private_urls=False`). CLI `fetch` and `bench` load other YAML/env settings via `load_config()` but ignore config/env `allow_private_urls`, requiring explicit `--allow-private`. `doctor --live` calls `load_config()` (default `False`, honoring YAML / `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS`). The Python API (`TlsExtractor()` / `extract_url()` / `extract_urls()`) defaults to `ExtractConfig()` (`allow_private_urls=False`) without automatically loading YAML or `HERMES_TLS_EXTRACT_*` settings (pass `config=load_config()` or `ExtractConfig(allow_private_urls=True)` explicitly); under default `proxy_mode="auto"`, runtime requests still consult sanitized ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env vars (pass `config=ExtractConfig(proxy_mode="direct")` for `extract_url()` / `extract_urls()` / `TlsExtractor`, or `TlsExtractor(env={})`, to disable ambient proxy lookup; `env={}` is accepted by `TlsExtractor`, not the sync helpers).
- **Binary aborts** — Non-error (`status < 400`) responses with recognized binary raster image/media/archive/executable MIME types (e.g., PNG/JPEG/GIF/WebP/BMP/TIFF/AVIF/ICO, `video/*`, `audio/*`, archives, `application/octet-stream` unless sniffed as PDF) abort immediately at header/magic-byte sniffing so `4xx`/`5xx` error/challenge responses still reach the block classifier.

## ✅ Test status

Offline tests run with zero network access (`addopts = "-m 'not live'"` in `pyproject.toml`):

```bash
ruff check __init__.py tls_extract tests && pytest
```

- **Offline suite:** **3,130+ passing offline tests** across 14 test modules (including `tests/test_docs_assets.py`, plus 3 platform/optional-dependency skips) covering config precedence & redaction, SSRF/DNS pinning/challenge classification, browser profiles, pooled & `curl-impersonate` transports, scheduler/single-flight/conditional cache, HTML/SPA/PDF/structured extractors, pipeline concurrency & cancellation, Hermes provider contract, CLI commands, plugin admission/isolation/scanner audit, and docs/assets parity.
- **Opt-in live suite (`pytest -m live`, `7/7` passed on Python `3.11.18` + `curl_cffi 0.17.1`):**

| Check | Result |
|---|---|
| `chrome` (`chrome154`) | HTTP/2 · JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99` · Akamai H2 `52d84b11737d980aef856699f885ca86` (`175.45 ms`) |
| `firefox` (`firefox160`) | HTTP/2 · JA4 `t13d1517h2_8daaf6152771_3cbfd9057e0d` · Akamai H2 `6ea73faa8fc5aac76bded7bd238f6433` |
| 4-URL parallel batch (`max_concurrency=4`, HTML + JSON + Python docs + PDF) | `637.74 ms` wall vs `1,079.45 ms` sum of individual request latencies (`4/4` HTTP/2) |

- **Standalone CLI benchmark check (`hermes-tls-extract bench --runs 3 --json`, 3 URLs: HTML + JSON + PDF = 9 requests):** `9/9` succeeded · `995.78 ms` wall · `9.04 URLs/s` · median `238.38 ms`.

## 🗂️ Layout

| | Path | Contents |
|:---:|---|---|
| 🧩 | `plugin.yaml` | Hermes Agent plugin manifest v2 (`kind: backend`, `provides_web_providers: [tls-extract]`) |
| 🔌 | `__init__.py` | Hermes entrypoint `register(ctx)` + unload cleanup + lazy public exports |
| 📦 | `pyproject.toml` | Package metadata, dependencies, optional `[fast-pdf]` / `[dev]`, CLI script, pytest & ruff config |
| 📄 | [`LICENSE`](LICENSE) | MIT license |
| 📋 | [`CHANGELOG.md`](CHANGELOG.md) | Release history (Keep a Changelog format) |
| 🤝 | [`CONTRIBUTING.md`](CONTRIBUTING.md) | Development setup, verification gates, and contributor guardrails |
| 🛡️ | [`SECURITY.md`](SECURITY.md) | Vulnerability reporting policy and threat model |
| 🤖 | [`AGENTS.md`](AGENTS.md) | Concise playbook and guardrails for AI coding agents |
| 📖 | `README.md` / `README.ru.md` / `README.zh.md` | English, Russian, and Simplified Chinese documentation |
| 🎨 | `assets/` | Custom SVG hero, before/after diagram, badges, inline chips, and footer icons |
| 📚 | [`docs/architecture.md`](docs/architecture.md) | Architecture, pipeline stages, security model, and Hermes host isolation |
| 🎛️ | [`docs/configuration.md`](docs/configuration.md) | Complete reference for `ExtractConfig`, `DomainRule`, env vars, and proxy failover |
| ⚙️ | `tls_extract/` | `models.py`, `config.py`, `policy.py`, `profiles.py`, `transport.py`, `scheduler.py`, `pipeline.py`, `hermes_provider.py`, `cli.py`, `__init__.py`, `__main__.py` |
| 📄 | `tls_extract/extractors/` | `charset.py`, `html.py`, `pdf.py`, `structured.py`, `__init__.py` |
| 🧪 | `tests/` | Offline unit/contract/hardening suite (`test_plugin_contract.py`, `test_hardening.py`, `test_docs_assets.py`, etc.) + opt-in `tests/live/test_live_fingerprint.py` |
| 🔁 | `.github/workflows/ci.yml` | GitHub Actions matrix (Linux / macOS / Windows × Python 3.11 / 3.12 / 3.13) |

## 🤝 Credits

| Role | Who |
|---|---|
| 👤 **Author & maintainer** | [**nazavod777**](https://github.com/nazavod777) |
| 🤖 **Built with AI tools** | <img src="assets/c-gemini.svg" height="20" align="absmiddle" alt="Gemini"> (Google) · <img src="assets/c-codex.svg" height="20" align="absmiddle" alt="Codex CLI"> (OpenAI) · <img src="assets/c-t3code.svg" height="20" align="absmiddle" alt="T3 Code"> (terminal) |

The AI tools above were used as development assistants — thanks to their teams. Design decisions, review, and responsibility for the code stay with the author.

## 📄 License

[MIT](LICENSE)

---

<div align="center"><sub>Like the project? Support the author ☕</sub></div>

<div align="center">

<a href="https://nazavod.dev"><img src="assets/site.svg" height="28" alt="nazavod.dev"></a> <a href="https://t.me/bio_nazavod"><img src="assets/telegram.svg" height="28" alt="Telegram"></a> <a href="https://github.com/nazavod777"><img src="assets/github.svg" height="28" alt="GitHub"></a> <a href="https://x.com/nazavod777"><img src="assets/x.svg" height="28" alt="X"></a> <a href="https://antidrain.me"><img src="assets/antidrain.svg" height="28" alt="AntiDrain"></a>

<br><br>
<a href="https://nazavod.dev/coffee/"><img src="assets/coffee.svg" width="300" height="54" alt="Buy me a coffee"></a>

</div>
