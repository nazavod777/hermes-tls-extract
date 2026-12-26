# Configuration — hermes-tls-extract

This reference is synchronized 1:1 with [`tls_extract/models.py`](../tls_extract/models.py), [`tls_extract/config.py`](../tls_extract/config.py), [`plugin.yaml`](../plugin.yaml), and [`tls_extract/cli.py`](../tls_extract/cli.py).

## Precedence

`load_config()` merges raw layers before coercion and validation (highest wins):

```text
overrides > env (HERMES_TLS_EXTRACT_*) > plugin_settings > YAML file > defaults
```

- **YAML file path:** explicit `--config` / `config_path`, else `HERMES_TLS_EXTRACT_CONFIG`, else `~/.config/hermes-tls-extract/config.yaml`.
- **Empty plugin-setting skip:** empty string values for `proxy`, `fallback_proxy`, and `curl_impersonate_bin` in `plugin_settings` are ignored so they do not clobber a lower YAML layer.
- **Hermes safety lock:** `TlsExtractProvider` always forces `allow_private_urls = False` unconditionally — via `load_config(..., force_disable_private=True)` when loading config from layers, and via direct `dataclasses.replace(..., allow_private_urls=False)` when an explicit `config` instance is passed (without calling `load_config()`).
- **Python API vs CLI loading:** The Python API (`TlsExtractor()` / `extract_url()` / `extract_urls()`) defaults to `ExtractConfig()` without automatically loading YAML or `HERMES_TLS_EXTRACT_*` overrides — pass `config=load_config()` to apply them (note that under default `proxy_mode="auto"`, runtime requests still inspect sanitized ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env vars; pass `config=ExtractConfig(proxy_mode="direct")` for `extract_url()`, `extract_urls()`, or `TlsExtractor`, or pass `env={}` to `TlsExtractor(env={})`, to disable ambient proxy lookup). CLI `fetch` and `bench` load other YAML/env settings via `load_config()`, but specifically ignore config/env `allow_private_urls` and require explicit `--allow-private`; `doctor --live` calls `load_config()`; and `TlsExtractProvider` always forces `allow_private_urls=False`.
- **Proxy URL validation:** `proxy`, `fallback_proxy`, and `DomainRule.proxy` must use `http`, `https`, `socks5`, or `socks5h`, with an explicit host, explicit port (`1..65535`), and no non-root path (only empty path or `/` is allowed), query, or fragment. Error messages never echo credentials.

## `ExtractConfig` Fields (31 total)

24 fields are exposed in `plugin.yaml` `config_schema`; 7 advanced tuning fields are configured via standalone YAML, environment variables, or the Python API.

| Field | Type | Default | Constraints | In `plugin.yaml` |
|---|---|---|---|---|
| `profile` | `str` | `"chrome"` | Non-empty string (rolling alias, `random`, or concrete target) | `str` |
| `escalation_profiles` | `tuple[str, ...]` | `("firefox", "safari", "chrome136")` | List of non-empty strings (comma-separated in env) | `list` |
| `transport` | `TransportKind` | `"auto"` | `"auto"`, `"curl_cffi"`, or `"curl_impersonate"` | `str` |
| `curl_impersonate_bin` | `str` | `""` | String without control characters; explicit path disables silent fallback | `str` |
| `http3` | `bool` | `False` | Boolean | `bool` |
| `max_concurrency` | `int` | `8` | Integer `>= 1` | `int` |
| `max_per_host` | `int` | `2` | Integer `>= 1` | `int` |
| `connect_timeout_s` | `float` | `10.0` | Finite number `> 0` | `float` |
| `read_timeout_s` | `float` | `20.0` | Finite number `> 0` | `float` |
| `total_timeout_s` | `float` | `30.0` | Finite number `> 0` | `float` |
| `max_redirects` | `int` | `10` | Integer `>= 0` | `int` |
| `max_retries` | `int` | `2` | Integer `>= 0` | `int` |
| `max_html_bytes` | `int` | `5242880` | Integer `>= 1024` (5 MiB) | `int` |
| `max_pdf_bytes` | `int` | `15728640` | Integer `>= 1024` (15 MiB) | `int` |
| `proxy` | `str \| None` | `None` | Validated proxy URL or `None` | `secret` (`HERMES_TLS_EXTRACT_PROXY`) |
| `fallback_proxy` | `str \| None` | `None` | Validated proxy URL or `None` | `secret` (`HERMES_TLS_EXTRACT_FALLBACK_PROXY`) |
| `proxy_mode` | `ProxyMode` | `"auto"` | `"auto"`, `"direct"`, or `"env"` | `str` |
| `verify_tls` | `bool` | `True` | Boolean (keep `True` except controlled local debugging) | `bool` |
| `extract_mode` | `ExtractMode` | `"auto"` | `"auto"`, `"article"`, `"full"`, or `"raw"` | `str` |
| `accept_language` | `str` | `"en-US,en;q=0.9"` | String without control characters | `str` |
| `enable_spa_rescue` | `bool` | `True` | Boolean | `bool` |
| `enable_pdf` | `bool` | `True` | Boolean | `bool` |
| `enable_site_fast_paths` | `bool` | `True` | Boolean | `bool` |
| `domain_rules` | `tuple[DomainRule, ...]` | `()` | Ordered list of `DomainRule` mappings (first match wins) | `list` |
| `allow_private_urls` | `bool` | `False` | Boolean (`TlsExtractProvider` forces `False`; CLI `fetch`/`bench` load other YAML/env settings but ignore config/env `allow_private_urls` and require `--allow-private`; `doctor --live` calls `load_config()`; Python API defaults to `ExtractConfig()` without loading YAML/`HERMES_TLS_EXTRACT_*` automatically) | No (YAML/env/API) |
| `jitter_min_s` | `float` | `0.05` | Finite number `>= 0`, `<= jitter_max_s` | No (YAML/env/API) |
| `jitter_max_s` | `float` | `0.25` | Finite number `>= 0`, `>= jitter_min_s` | No (YAML/env/API) |
| `retry_backoff_base_s` | `float` | `0.4` | Finite number `>= 0` | No (YAML/env/API) |
| `max_retry_after_s` | `float` | `15.0` | Finite number `>= 0` | No (YAML/env/API) |
| `cache_ttl_s` | `float` | `60.0` | Finite number `>= 0` | No (YAML/env/API) |
| `cache_max_entries` | `int` | `128` | Integer `>= 0` | No (YAML/env/API) |

### `proxy_mode` behavior

- `auto`: if `rule.bypass_proxy` is true, connect directly; else use `rule.proxy`, else `config.proxy`, else sanitized ambient env proxy (`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`, honoring `NO_PROXY`).
- `direct`: ignore `proxy`, `fallback_proxy`, `rule.proxy`, and ambient env proxies.
- `env`: if `rule.bypass_proxy` is true, connect directly; else if `rule.proxy` is set, use `rule.proxy`; otherwise always ignore `config.proxy` and read only sanitized ambient env proxies (`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`, honoring `NO_PROXY`).

## `DomainRule` Fields (8 total)

`domain_rules` is evaluated in order; the first matching rule wins. Patterns are normalized to lowercase, trailing dots stripped, fullwidth/CJK dots converted to ASCII `.`, and non-wildcard non-ASCII labels punycode-normalized. Exact hosts match directly; `*.example.com` matches subdomains only (not the apex `example.com`); standard glob characters (`*`, `?`, `[...]`) match via `fnmatchcase`.

| Field | Type | Default | Description |
|---|---|---|---|
| `pattern` | `str` | Required | Hostname, `*.domain` suffix pattern, or glob (non-empty, no whitespace/control chars) |
| `profile` | `str \| None` | `None` | Override primary TLS profile for matching hosts |
| `proxy` | `str \| None` | `None` | Override outbound proxy URL (validated, redacted in summaries) |
| `extract_mode` | `ExtractMode \| None` | `None` | Override extraction mode (`auto`, `article`, `full`, `raw`) |
| `headers` | `tuple[tuple[str, str], ...]` | `()` | Extra headers (mapping or list of `[name, value]` pairs; sensitive headers redacted in diagnostics) |
| `timeout_s` | `float \| None` | `None` | Override `total_timeout_s` (finite number `> 0`) |
| `impersonate` | `bool` | `True` | Disable browser TLS impersonation when `False` |
| `bypass_proxy` | `bool` | `False` | Always connect directly, bypassing `proxy`, `fallback_proxy`, and env proxies |

## Environment Variables (31 `HERMES_TLS_EXTRACT_*` + 1 fallback)

Boolean env vars accept `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off` (case-insensitive). `HERMES_TLS_EXTRACT_ESCALATION_PROFILES` accepts a comma-separated list.

| Environment Variable | Maps To | Notes |
|---|---|---|
| `HERMES_TLS_EXTRACT_CONFIG` | Config YAML path | Overrides default `~/.config/hermes-tls-extract/config.yaml` (when `--config` is not passed) |
| `HERMES_TLS_EXTRACT_PROFILE` | `profile` | Also listed in `plugin.yaml` `optional_env` |
| `HERMES_TLS_EXTRACT_ESCALATION_PROFILES` | `escalation_profiles` | Comma-separated profile list |
| `HERMES_TLS_EXTRACT_TRANSPORT` | `transport` | `auto`, `curl_cffi`, or `curl_impersonate` |
| `HERMES_TLS_EXTRACT_CURL_BIN` | `curl_impersonate_bin` | Primary env lookup for `curl-impersonate` binary |
| `HERMES_TLS_EXTRACT_HTTP3` | `http3` | Boolean |
| `HERMES_TLS_EXTRACT_MAX_CONCURRENCY` | `max_concurrency` | Integer `>= 1` |
| `HERMES_TLS_EXTRACT_MAX_PER_HOST` | `max_per_host` | Integer `>= 1` |
| `HERMES_TLS_EXTRACT_CONNECT_TIMEOUT_S` | `connect_timeout_s` | Float `> 0` |
| `HERMES_TLS_EXTRACT_READ_TIMEOUT_S` | `read_timeout_s` | Float `> 0` |
| `HERMES_TLS_EXTRACT_TOTAL_TIMEOUT_S` | `total_timeout_s` | Float `> 0` |
| `HERMES_TLS_EXTRACT_MAX_REDIRECTS` | `max_redirects` | Integer `>= 0` |
| `HERMES_TLS_EXTRACT_MAX_RETRIES` | `max_retries` | Integer `>= 0` |
| `HERMES_TLS_EXTRACT_MAX_HTML_BYTES` | `max_html_bytes` | Integer `>= 1024` |
| `HERMES_TLS_EXTRACT_MAX_PDF_BYTES` | `max_pdf_bytes` | Integer `>= 1024` |
| `HERMES_TLS_EXTRACT_PROXY` | `proxy` | Secret-typed in `plugin.yaml`; never written to Hermes `config.yaml` |
| `HERMES_TLS_EXTRACT_FALLBACK_PROXY` | `fallback_proxy` | Secret-typed in `plugin.yaml`; never written to Hermes `config.yaml` |
| `HERMES_TLS_EXTRACT_PROXY_MODE` | `proxy_mode` | `auto`, `direct`, or `env` |
| `HERMES_TLS_EXTRACT_VERIFY_TLS` | `verify_tls` | Boolean |
| `HERMES_TLS_EXTRACT_EXTRACT_MODE` | `extract_mode` | `auto`, `article`, `full`, or `raw` |
| `HERMES_TLS_EXTRACT_ACCEPT_LANGUAGE` | `accept_language` | HTTP `Accept-Language` value |
| `HERMES_TLS_EXTRACT_ENABLE_SPA_RESCUE` | `enable_spa_rescue` | Boolean |
| `HERMES_TLS_EXTRACT_ENABLE_PDF` | `enable_pdf` | Boolean |
| `HERMES_TLS_EXTRACT_ENABLE_SITE_FAST_PATHS` | `enable_site_fast_paths` | Boolean |
| `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS` | `allow_private_urls` | Boolean; ignored (forced `False`) in `TlsExtractProvider` and ignored by CLI `fetch`/`bench` (which load other YAML/env settings but require `--allow-private`); honored by `doctor --live` and Python API callers that pass `config=load_config()` |
| `HERMES_TLS_EXTRACT_JITTER_MIN_S` | `jitter_min_s` | Float `>= 0` |
| `HERMES_TLS_EXTRACT_JITTER_MAX_S` | `jitter_max_s` | Float `>= 0` |
| `HERMES_TLS_EXTRACT_RETRY_BACKOFF_BASE_S` | `retry_backoff_base_s` | Float `>= 0` |
| `HERMES_TLS_EXTRACT_MAX_RETRY_AFTER_S` | `max_retry_after_s` | Float `>= 0` |
| `HERMES_TLS_EXTRACT_CACHE_TTL_S` | `cache_ttl_s` | Float `>= 0` |
| `HERMES_TLS_EXTRACT_CACHE_MAX_ENTRIES` | `cache_max_entries` | Integer `>= 0` |
| `AGENT_HTTP_IMPERSONATE_BIN` | `curl_impersonate_bin` (fallback) | Used when `curl_impersonate_bin` is empty/unset (direct `resolve_curl_impersonate_bin()` lookup checks `HERMES_TLS_EXTRACT_CURL_BIN` first and falls back if unset or non-executable). When `load_config()` populates `curl_impersonate_bin` from a non-empty `HERMES_TLS_EXTRACT_CURL_BIN`, that explicit configured path disables fallback |

## Practical Recipes

### 1. Hermes `~/.hermes/config.yaml`

Leave `web.search_backend` on your preferred search backend and point `web.extract_backend` at `tls-extract`. Non-secret plugin overrides live under `plugins.entries.hermes-tls-extract.settings` (the exact path read and written by `hermes tls-extract setup --write-hermes`):

```yaml
web:
  search_backend: tavily   # or your existing search backend
  extract_backend: tls-extract
  keyless_rescue: false    # optional: disables Hermes keyless rescue for both web_extract and web_search

plugins:
  entries:
    hermes-tls-extract:
      settings:
        profile: chrome
        escalation_profiles:
          - firefox
          - safari
          - chrome136
        max_concurrency: 8
        max_per_host: 2
        enable_spa_rescue: true
        enable_pdf: true
        enable_site_fast_paths: true
```

Set secret-typed proxy values via `hermes plugins config hermes-tls-extract` (or export `HERMES_TLS_EXTRACT_PROXY` / `HERMES_TLS_EXTRACT_FALLBACK_PROXY` in your shell/service environment), never as plaintext inside `config.yaml`.

Hermes skips its one-shot keyless rescue whenever any page's final returned error matches `HTTP <code> from origin: ...`, and triggers rescue — when both `keyless_rescue` and `keyless_fallback` under `web:` are enabled (both default to `true`) — when the provider raises an exception (including dispatch timeout) **or** every uncached URL dispatched to the provider finishes with a **non-origin error** (e.g., timeouts, transport/connection errors, pre-classification aborts like `ResponseTooLargeError`, or local extraction errors such as HTTP 200 PDF when `enable_pdf: false`). For strictly local-only extraction across all failure modes, nest `keyless_rescue: false` (or `keyless_fallback: false`) under `web:` in `~/.hermes/config.yaml` (as shown above; either shared `web:` setting disables one-shot keyless rescue for both `web_extract` and `web_search`).

### 2. Direct-first + `fallback_proxy`

Leave `proxy` unset — with `proxy_mode: auto` (or `env`), `bypass_proxy: false`, and **no ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env proxy matching the host** — so healthy sites connect directly with zero proxy latency. `fallback_proxy` activates on the **final retry attempt** (`attempt == max_retries`, requiring `max_retries >= 1`) after earlier direct attempts fail on retryable soft blocks, rate limits, `502`/`503`/`504` responses, or transient transport errors (plain `500`/`501`/`505` do not retry):

```yaml
profile: chrome
proxy_mode: auto
max_retries: 2
fallback_proxy: socks5h://proxy.example:1080
```

For an explicit primary proxy instead, set `proxy: http://proxy.example:8080` (note that `fallback_proxy` is only used when no primary proxy — `rule.proxy`, `config.proxy`, or matching env proxy — is active).

### 3. Per-domain rules (`~/.config/hermes-tls-extract/config.yaml`)

```yaml
profile: chrome
proxy_mode: auto
fallback_proxy: socks5h://proxy.example:1080
cache_ttl_s: 120
cache_max_entries: 256
domain_rules:
  - pattern: "*.docs.example"
    extract_mode: full
    bypass_proxy: true
  - pattern: "archive.example"
    profile: safari
    proxy: http://proxy.example:8080
    timeout_s: 45
  - pattern: "api.example"
    extract_mode: raw
    impersonate: false
    headers:
      - - Accept
        - application/json
```

`setup --write-standalone` automatically applies mode `0600` on POSIX when a standalone YAML contains proxies or sensitive headers.

### 4. Safe `setup` workflow

Always preview first with `--dry-run`, then write only the file you want:

```bash
# Preview both Hermes and standalone YAML snippets (writes nothing)
hermes tls-extract setup --dry-run --profile chrome --fallback-proxy socks5h://proxy.example:1080

# Write Hermes config.yaml atomically (preserving existing keys; proxy goes to Hermes secret writer)
hermes tls-extract setup --write-hermes --profile chrome --fallback-proxy socks5h://proxy.example:1080

# Write standalone ~/.config/hermes-tls-extract/config.yaml atomically
hermes tls-extract setup --write-standalone --profile chrome --fallback-proxy socks5h://proxy.example:1080
```

### 5. CLI Command Summary

| Command | Purpose | Key Flags |
|---|---|---|
| `fetch <url...>` | Extract one or more URLs | `--mode`, `--profile`, `--transport`, `--proxy`, `--fallback-proxy`, `--proxy-mode`, `--http3`, `--timeout`, `--max-concurrency`, `--max-per-host`, `--max-retries`, `--allow-private`, `--no-verify-tls`, `--no-spa-rescue`, `--no-pdf`, `--no-fast-paths`, `--header`, `--bypass-cache`, `--config`, `--json`, `--out` |
| `doctor` | Inspect runtime, deps, config, and optional live probe | `--live`, `--live-url`, `--profile`, `--config`, `--json` |
| `profiles` | List discovered browser TLS profiles and aliases | `--family`, `--config`, `--json` |
| `setup` | Preview or atomically write Hermes/standalone YAML | `--profile`, `--transport`, `--proxy`, `--fallback-proxy`, `--proxy-mode`, `--http3`, `--hermes-config`, `--config`, `--write-hermes`, `--write-standalone`, `--dry-run`, `--json` |
| `bench <url...>` | Benchmark repeated extraction rounds | `--runs`, `--mode`, `--profile`, `--max-concurrency`, `--max-per-host`, `--use-cache`, `--allow-private`, `--config`, `--json` |
