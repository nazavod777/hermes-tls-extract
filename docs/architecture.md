# Architecture — hermes-tls-extract

`hermes-tls-extract` is a local TLS/HTTP/2/HTTP/3 browser-impersonating `web_extract` backend for Hermes Agent (and a standalone Python/CLI library). It runs locally with zero required API keys, preserves Hermes Agent's built-in URL safety/caching/truncation layers, and never attempts to bypass interactive bot challenges.

```mermaid
flowchart TD
    A["Hermes Agent web_extract"] --> B["TlsExtractProvider (hermes_provider.py)"]
    P["CLI / Python API"] --> C["TlsExtractor (pipeline.py)"]
    B --> C
    C --> D["FetchScheduler (scheduler.py) - concurrency, per-host jitter, single-flight, 304 cache"]
    D --> E["AdaptiveTlsTransport (transport.py) - escalation chain & direct-first fallback proxy"]
    E --> F["CurlCffiTransport / SessionPool (or CurlImpersonateTransport)"]
    F --> G["policy.py - per-hop SSRF, DNS RESOLVE pin, cookie isolation"]
    G --> H["HTTP response / early binary abort"]
    H --> I{"block classifier (policy.py)"}
    I -->|hard_challenge| J["HTTP code from origin: ... — use browser tool"]
    I -->|ok| K["ThreadPoolExecutor parse pipeline"]
    K --> L["pdf.py -> charset.py + structured.py / html.py"]
    L --> M["ExtractResult.to_hermes_dict()"]
```

## 1. Hermes Agent Native Plugin Contract

- **Manifest (`plugin.yaml`):** `manifest_version: 2`, `name: hermes-tls-extract`, `kind: backend`, `requires_hermes: ">=0.20"`, `provides_web_providers: [tls-extract]`, `provides_tools: []`, `provides_hooks: []`. Exposes 24 user-facing keys in `config_schema` (with `proxy` and `fallback_proxy` typed as `secret` bound to `HERMES_TLS_EXTRACT_PROXY` and `HERMES_TLS_EXTRACT_FALLBACK_PROXY`) and 5 entries in `optional_env`.
- **Entrypoint (`__init__.py`):** `register(ctx)` adds `_PLUGIN_ROOT` to `sys.path`, registers `TlsExtractProvider(ctx)` via `ctx.register_web_search_provider(provider)`, attaches cleanup with optional `ctx.on_unload(provider.close)`, and registers the optional `hermes tls-extract` CLI subcommand when `ctx.register_cli_command` is present. Package-level exports resolve lazily via `__getattr__`.
- **Lazy imports:** Neither `register()` nor `is_available()` imports `curl_cffi`, `trafilatura`, or `tls_extract.pipeline`. Availability checks use `importlib.util.find_spec` (plus module cache inspection) and `resolve_profile(..., allow_curl_cffi_import=False)` with zero network access.
- **Zero private Hermes imports:** During runtime extraction (`tls_extract/hermes_provider.py`), only 6 public, optional Hermes APIs are touched, each guarded with `try/except ImportError`:
  - `agent.web_search_provider` (`WebSearchProvider`, `get_provider_env`)
  - `agent.secret_scope` (`UnscopedSecretError`, `current_secret_scope`, `is_multiplex_active`)
  - `agent.estop:check_paused`
  - `agent.redact:redact_sensitive_text`
  - `hermes_cli.config` (`get_env_value`)
  - `tools.url_safety:is_safe_url`
  During `setup --write-hermes`, `tls_extract/cli.py` additionally uses optional `hermes_cli.config` (`get_hermes_home`, `save_env_value`) and `hermes_cli.gateway_setup_wizard` (`save_env_values`) when saving secret-typed proxy env values.
- **`plugins.isolation: host` compatibility:** Optional `ctx` hooks (`on_unload`, `register_cli_command`) degrade cleanly when absent; under `plugins.isolation: host`, Hermes skips `register_cli_command`, so `hermes tls-extract` is wired in-process only (standalone `hermes-tls-extract` and `python -m tls_extract` remain available). External `tools.url_safety:is_safe_url` checks execute on bounded daemon threads guarded by `_UrlSafetyGate` (`max_inflight=8`, `max_waiters=64`, `timeout_s=5.0`) without relying on the event loop's default executor.
- **Zero built-in `web_extract` collisions:** Because the plugin registers only a `web_extract` provider (`provides_tools: []`, `provides_hooks: []`, `supports_search() -> False`, `supports_extract() -> True`), Hermes keeps owning secret URL checks, `website_policy`, disk caching keyed by `metadata.sourceURL`, head+tail truncation, and base64 image stripping.
- **Ref-counted slot swapping & cleanup:** `TlsExtractProvider` tracks active requests in `_ExtractorSlot` so live config or env changes retire old extractors only after in-flight extractions finish. Pending cross-loop closes are tracked via `_PendingClose` and weak per-loop `_LoopWatchdog` callbacks so closed event loops never leak tasks or warnings.

## 2. Result & Error Contract (`ExtractResult` / `ExtractMetadata`)

`tls_extract/models.py` defines `ExtractResult` and `ExtractMetadata`. Calling `to_hermes_dict()` emits:

```json
{
  "url": "https://example.com/final",
  "title": "Page title",
  "content": "Clean extracted Markdown or text",
  "raw_content": "Clean extracted Markdown or text",
  "metadata": {
    "sourceURL": "https://example.com/original",
    "finalURL": "https://example.com/final",
    "title": "Page title",
    "statusCode": 200
  }
}
```

Key invariants:

- **`url` vs `metadata.sourceURL` vs `metadata.finalURL`:** `metadata.sourceURL` is always the originally requested URL (used by Hermes for cache keying), while `url` and `metadata.finalURL` reflect the final post-redirect URL. Userinfo credentials are stripped before emission.
- **`raw_content` vs `raw_html`:** `raw_content` contains clean extracted text (defaulting to `content`), never raw HTML. `raw_html` is stored on the Python dataclass for local inspection only and is never emitted by `to_hermes_dict()`.
- **Optional `error`:** Omitted from `to_hermes_dict()` when `None`; present as a redacted string on failure.
- **Optional metadata keys** (emitted only when populated/truthy): `contentType`, `author`, `publishedDate`, `siteName`, `language`, `profile`, `transport`, `httpVersion`, `extractionMethod`, `blockVendor`, `warning`, `elapsedMs`, `retryCount`, `proxyUsed`, `fromCache`, `blockKind` (when not `"none"`), and `pageCount`.
- **Origin error contract:** `format_origin_http_error(status_code, detail)` in `tls_extract/policy.py` produces `HTTP <code> from origin: <detail>` (and `— use browser tool` on hard challenges), matching Hermes's `is_origin_http_error` check. When the provider's **final returned error** for any page in the call is formatted as `HTTP <code> from origin: ...`, Hermes does **not** invoke its one-shot keyless rescue (`_backend_failed_whole_batch`). `is_keyless_available() -> False` declares this provider is not a keyless-ring backend itself. Conversely, Hermes triggers one-shot keyless rescue — when both `keyless_rescue` and `keyless_fallback` under `web:` are enabled (both default to `true`) — if the provider raises an exception (including dispatch timeout) **or** every uncached URL dispatched to the provider in that call (after Hermes's disk-cache lookup) finishes with a **non-origin error** (no `HTTP <code> from origin:` among the final errors — e.g., timeouts, transport/connection errors, pre-classification aborts like `ResponseTooLargeError`, or local extraction errors such as HTTP 200 PDF when `enable_pdf: false`). Setting either `keyless_rescue: false` or `keyless_fallback: false` under `web:` in `~/.hermes/config.yaml` disables one-shot keyless rescue across all failure modes (shared setting affecting both `web_extract` and `web_search`).

## 3. TLS / HTTP/2 / HTTP/3 Transport Layer (`profiles.py`, `transport.py`)

- **Dynamic profile discovery (`profiles.py`):** Queries `curl_cffi.requests.BrowserType` dynamically when installed (49 canonical targets on the current `curl-cffi` release), excluding deprecated underscore duplicates when a canonical target exists, and falling back to a static catalog (`_FALLBACK_PROFILES`) when `curl_cffi` is absent.
- **Rolling aliases:** Resolve via `curl_cffi.requests.utils.resolve_latest_browser_type` (with version-sorted local fallback):
  - `chrome` → `chrome154`
  - `chrome_macos` → `chrome152_macos`
  - `chrome_android` → `chrome131_android`
  - `firefox` → `firefox160`
  - `safari` → `safari270`
  - `safari_ios` → `safari270_ios`
  - `edge` → `edge101`
  - `tor` → `tor145`
  - `random` deterministically hashes the normalized host via SHA-256 across desktop rolling aliases (`chrome`, `firefox`, `safari`, falling back to `edge`, `tor`).
- **Navigation & Client Hints headers:** `build_navigation_headers()` sets `Accept-Language` (and optional `Referer`) while leaving `User-Agent` and `Sec-CH-UA*` to `curl_cffi`'s `default_headers=True` so HTTP headers stay consistent with the TLS/JA3/HTTP/2 fingerprint. Hop-by-hop headers and obvious bot `User-Agent` strings (`python-requests`, `python-urllib`, `httpx`, `aiohttp`, `curl/`, `wget/`) are stripped.
- **Event-loop-safe `SessionPool`:** Maintains pooled `curl_cffi.requests.AsyncSession` instances per event loop inside `_WeakLoopMap` (a thread-safe `RLock` dictionary holding `weakref.ref` keys to `asyncio.AbstractEventLoop` to avoid GC-finalizer races). Sessions are keyed by `PoolKey = (impersonate_target, proxy_url, verify_arg, http3, resolve_entry)` for TLS session resumption and HTTP/2 multiplexing, with `max_sessions=64` and `idle_ttl_s=120.0`.
- **Dual transport backends:**
  - `CurlCffiTransport` (default): in-process async `curl_cffi` with optional HTTP/3 (`http3: true`; activates only on direct non-proxied connections with impersonation enabled and an HTTP/3-capable profile where `profile.supports_http3` is true, e.g., not `tor`).
  - `CurlImpersonateTransport` (optional): argv-only subprocess adapter invoking `curl-impersonate`. Binary lookup checks explicit `curl_impersonate_bin` first (never silently falling back if set to an invalid path), then `HERMES_TLS_EXTRACT_CURL_BIN`, `AGENT_HTTP_IMPERSONATE_BIN`, `~/.local/share/agent-http/vendor/curl-impersonate-*`, and `PATH` (`curl-impersonate`, `curl-impersonate-chrome`).
- **`AdaptiveTlsTransport` escalation ladder:**
  - Builds a deduplicated chain from `profile` + `escalation_profiles` (default: `chrome` → `firefox` → `safari` → `chrome136`), capped at `1 + max_retries` attempts within `total_timeout_s`. With the default `max_retries=2`, up to 3 attempts run (`chrome` → `firefox` → `safari`; `chrome136` is reached when `max_retries >= 3` or when earlier targets are deduplicated).
  - Uses **direct-first → `fallback_proxy`**: when no primary proxy is active (`rule.proxy` and `config.proxy` are unset, and no ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env proxy matches the host), `proxy_mode != "direct"`, and `bypass_proxy` is `false`, earlier attempts connect directly and the final retry attempt (`attempt == max_retries`, requiring `max_retries >= 1`) uses `fallback_proxy` after retryable soft blocks, rate limits, `502`/`503`/`504` responses, or transient transport errors (plain `500`/`501`/`505` do not retry).
  - On retryable `soft_block` responses, adds the origin root URL as `Referer`. Honors `Retry-After` on HTTP `429` rate-limit responses (bounded by `max_retry_after_s`), with exponential backoff from `retry_backoff_base_s`.
  - Non-retryable errors (`SSRFBlockedError`, `BinaryContentAbortedError`, `ResponseTooLargeError`, `TooManyRedirectsError`, `ExtractionCancelledError`, `hard_challenge`, `auth_wall`) return immediately without wasting retries.
- **Early binary abort & strict ceilings:** Response headers are inspected before streaming the body. For non-error responses (`status_code < 400`), abortable media/archive MIME types stop immediately (`BinaryContentAbortedError`), and ambiguous `application/octet-stream` responses sniff up to 16 bytes via `sniff_binary_magic()` (plus chunked `%PDF-` prefix sniffing within the first 1024 bytes when `enable_pdf=True`) so `4xx`/`5xx` error and challenge responses still reach the block classifier. Bodies exceeding `max_html_bytes` (5 MiB) or `max_pdf_bytes` (15 MiB) abort with `ResponseTooLargeError`.

## 4. Scheduler & Concurrency (`scheduler.py`)

- **Concurrency & host politeness:** `FetchScheduler` maintains per-loop state in `_WeakLoopMap` with a global semaphore (`max_concurrency=8`), per-host semaphores (`max_per_host=2`), and polite random jitter (`jitter_min_s=0.05`..`jitter_max_s=0.25`) between repeated hits to the same host.
- **Single-flight deduplication:** Concurrent callers requesting the same SHA-256 request key (normalized URL, profile, proxy signature, and non-sensitive effective config hash) coalesce onto one in-flight task with per-waiter cancellation isolation (`_InflightEntry`, `_TrackedTask`). `_TrackedTask` separates external cancellations from internal `TaskGroup`/`Timeout` cancellations. Bypassed when `bypass_cache=True` or when sensitive request headers are present.
- **Conditional cache (`ConditionalCache`):** In-memory LRU (`cache_ttl_s=60.0`, `cache_max_entries=128`) honoring `Cache-Control` and storing `ETag` / `Last-Modified`. Stale entries send `If-None-Match` / `If-Modified-Since` and reuse cached bodies on `304 Not Modified` (skipped for redirected responses). Bypassed (both lookup and storage) when `bypass_cache=True` or when sensitive request headers are present.
- **Cooperative cancellation:** `is_cancelled` propagates from `TlsExtractProvider` (where it combines caller cancellation with `agent.estop:check_paused`) through `FetchScheduler`, `AdaptiveTlsTransport`, and the parse worker gate.

## 5. Extraction Pipeline (`pipeline.py`, `extractors/`)

When `enable_site_fast_paths=True`, `effective_mode != "raw"`, no sensitive request headers are present, and no matching `DomainRule` sets `headers` or `proxy`, `rewrite_fast_path_url()` (`extractors/structured.py`) runs **pre-fetch** to rewrite safe `https://github.com/<owner>/<repo>/blob/<ref>/<file>` URLs (with known text/code extensions and no query string or path traversal) to `raw.githubusercontent.com`.

CPU-bound response decoding and parsing run inside a dedicated `ThreadPoolExecutor` (`max_parse_workers=4`) guarded by a two-phase `_ParseSubmission` event gate so cancelled or rejected submissions never waste worker threads. Inside `_parse_response_sync()`, dispatch runs in exact order:

1. **PDF Check First (`extractors/pdf.py`):**
   `is_pdf_response()` (MIME type or `%PDF-` magic prefix) runs before structured and HTML checks (so even `text/plain` starting with `%PDF-` routes to PDF extraction). Uses optional `pymupdf` (`fitz`, serialized with `_PYMUPDF_LOCK`) when installed and falls back to pure-Python `pypdf` with thread-local warning capture. Detects password-protected and scanned/image-only PDFs; caps at `max_pages=200`.
2. **Structured Formats (`extractors/structured.py` + `extractors/charset.py`):**
   `detect_structured_kind()` identifies `markdown`, `plaintext`, `json` (depth limit 64, duplicate-key guard), `yaml` (`_BoundedSafeLoader` with depth 64, 10,000-node, and alias-expansion limits), `xml`, or `feed` (RSS 1.0/2.0, RDF, Atom; up to 100 entries), then decodes bytes via `decode_bytes()` (`charset.py`) and runs `extract_structured()`.
3. **3-Phase HTML (`extractors/charset.py` + `extractors/html.py` + `pipeline.py`):**
   Decodes bytes via `decode_bytes()` (`charset.py`: BOM UTF-32 before UTF-16 → HTTP `Content-Type` charset → XML 1.0 encoding declaration → HTML `<meta charset>` / `http-equiv` → strict UTF-8 → `charset_normalizer` → lossy UTF-8) and parses HTML5 through `markupever` (`html5ever`) into an `lxml.html` tree, then runs:
   - `mode="raw"`: extracts HTML via `mode="full"` (`lxml` + `markdownify`, plus SPA rescue when enabled), overrides `extraction_method="raw"`, and stores decoded HTML on `ExtractResult.raw_html` (`to_hermes_dict()` still emits only clean extracted `content`/`raw_content`, never raw HTML).
   - `mode="article"`: runs `trafilatura`.
   - `mode="full"`: runs `lxml` + `markdownify`.
   - `mode="auto"`: runs `trafilatura` first; runs `markdownify` if output is `< 200` chars (`_STAGE1_MIN_CHARS`) or the DOM has rich code/table blocks. When `trafilatura` is `< 200` chars, switches to `markdownify` whenever `len(stage2) > len(stage1)` (unless `stage2` introduces unclosed code fences that `stage1` did not have); when `trafilatura` is `>= 200` chars, switches only if `stage2` recovers missing structured content and either grows non-whitespace length by `>= 1.5x` (`_STAGE2_GROWTH_RATIO`) or recovers missing fenced code blocks without shrinking.
   - **SPA rescue:** runs after **any** HTML mode (`auto`, `article`, `full`, or `raw`) whenever `enable_spa_rescue=True` and extracted `content` is `< 180` chars (`_STAGE3_TRIGGER_CHARS`), inspecting JSON-LD (`application/ld+json`), `__NEXT_DATA__`, `window.__NUXT__`, OpenGraph/meta descriptions, and `<noscript>` content.
- **Text hygiene & safe links (`extractors/__init__.py`):** `clean_markdown_text()`, `strip_data_uri_images()`, `resolve_url_whatwg()`, `is_safe_link_url()`, and `escape_md_block_boundaries()` strip invisible characters and reject unsafe link schemes.

## 6. Challenge Classification & Security Model (`policy.py`)

`tls_extract/policy.py` has stdlib-only top-level imports and lazily uses `ada_url`, `markupever`, and `charset_normalizer` for WHATWG URL normalization, HTTP 200 interstitial parsing, and preview decoding, falling back cleanly if unavailable.

- **Per-hop SSRF guard:** Both transports set `allow_redirects=False` and validate every hop manually (up to `max_redirects=10`). Blocks non-HTTP(S) schemes, userinfo credentials, loopback, unspecified, private RFC 1918 / ULA, link-local / cloud metadata, CGNAT, multicast, reserved ranges, and local suffixes (`.local`, `.internal`, `.lan`, `.home.arpa`, `.localdomain`). POSIX `inet_aton`-style octal/hex/decimal/abbreviated IPv4 forms are normalized to IPv4 before checking against blocked ranges (public normalized IPv4 addresses are allowed). IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-compatible IPv6 (`::/96`), and well-known NAT64 (`64:ff9b::/96`) inspect their embedded IPv4 address (blocking non-public embedded IPv4, allowing public ones), while local-use NAT64 (`64:ff9b:1::/48`) is blocked unconditionally.
- **DNS rebinding mitigation:** In **direct mode** (non-proxy connections), `resolve_and_validate_target()` resolves all candidate IPs, validates every address against SSRF policy, and pins the chosen IP into libcurl via `CurlOpt.RESOLVE` (or `--resolve` for `curl-impersonate`). Through a proxy, local SSRF DNS validation and `RESOLVE` pinning are skipped: HTTP/HTTPS proxies and `socks5h://` resolve hostnames on the proxy side, whereas `socks5://` resolves hostnames locally before connecting to the proxy (use `socks5h://` for proxy-side DNS).
- **Cross-origin header & cookie isolation:** `strip_cross_origin_headers()` drops `authorization`, `proxy-authorization`, `cookie`, `x-api-key`, `api-key`, and `x-auth-token` across origins. Cookies live in a fresh `_ScopedCookieJar` **per attempt** (`_MAX_COOKIES_PER_JAR = 64`), shared across that attempt's redirect chain and never persisted across retries or unrelated URLs.
- **Secret & credential redaction:** `redact_url_credentials()` and `redact_text_secrets()` (`tls_extract/policy.py`), `redact_proxy_url()` (`tls_extract/models.py`), and `redact_config_text()` and `safe_config_summary()` (`tls_extract/config.py`) scrub URL credentials, proxy passwords, and sensitive headers from logs, errors, CLI output, and diagnostics. When running inside Hermes, `agent.redact:redact_sensitive_text` adds an extra redaction pass.
- **Ambient environment sanitization:** `sanitize_env_for_external()` specifically drops local `agy-region-fixer` MITM proxy/CA env vars (and loopback proxy env vars when paired with an `agy-region-fixer` CA file) for external hosts, while preserving all env vars for `googleapis.com` and keeping genuine external proxies and other custom CA files intact.
- **Block & HTTP 200 interstitial classification:** `classify_response_block()` categorizes responses into `none`, `soft_block`, `hard_challenge`, `auth_wall`, `rate_limit`, or `origin_error`. Without a recognized WAF vendor header/cookie marker, body-only access-denied `soft_block` matching applies only to bodies `< 16 KiB` (`_SOFT_BLOCK_MAX_BODY_BYTES = 16384`): HTTP `503` still retries as a transient `origin_error` even at `>= 16 KiB` (alongside `502`/`504`), whereas `403`/`406`/`418` at `>= 16 KiB` without WAF vendor markers classify as non-retryable `origin_error`. Non-retryable `auth_wall` responses fail fast with credential hints (`401` → `provide authentication credentials`, `407` → `configure proxy credentials`) rather than `use browser tool`. For HTTP 200 HTML bodies, bounded DOM + JS/CSS visibility analysis checks rendered text, headings, and widget IDs (`cf-turnstile`, `g-recaptcha`, `h-captcha`, `px-captcha`, `aws-waf-captcha`) so technical articles mentioning Cloudflare or CAPTCHAs extract normally while genuine interactive challenge pages return `hard_challenge` (`HTTP <code> from origin: ... — use browser tool`, non-retryable).

## 7. Module Map

| Module | Responsibility |
|---|---|
| `__init__.py` | Hermes plugin entrypoint (`register`, `on_unload`, CLI hook) and lazy exports |
| `plugin.yaml` | Manifest v2 metadata, `config_schema` (24 keys), and `optional_env` |
| `tls_extract/models.py` | `DomainRule`, `ExtractConfig`, `FetchResponse`, `ExtractMetadata`, `ExtractResult`, proxy validation/redaction |
| `tls_extract/config.py` | Precedence loader, YAML/env coercion, domain matching, proxy resolution, config redaction |
| `tls_extract/profiles.py` | Dynamic `curl_cffi` catalog, rolling aliases, navigation headers, `curl-impersonate` lookup |
| `tls_extract/policy.py` | SSRF, DNS pinning, env/header sanitization, secret redaction, block/interstitial classifier |
| `tls_extract/transport.py` | `SessionPool`, `CurlCffiTransport`, `CurlImpersonateTransport`, `AdaptiveTlsTransport`, binary/PDF abort |
| `tls_extract/scheduler.py` | `FetchScheduler`, `ConditionalCache`, `_WeakLoopMap`, `_TrackedTask`, single-flight dedup |
| `tls_extract/pipeline.py` | `TlsExtractor`, `ThreadPoolExecutor` parse offload, sync/async convenience helpers |
| `tls_extract/hermes_provider.py` | `TlsExtractProvider`, optional Hermes integrations, `_UrlSafetyGate`, cross-loop cleanup |
| `tls_extract/cli.py` | `fetch`, `doctor`, `profiles`, `setup`, `bench` commands and safe atomic config writer |
| `tls_extract/extractors/charset.py` | Deterministic encoding detection and `markupever` → `lxml.html` HTML5 parser |
| `tls_extract/extractors/structured.py` | Markdown/plaintext/JSON/YAML/XML/feed extractors and GitHub raw fast-path |
| `tls_extract/extractors/pdf.py` | Optional `pymupdf` fast path and `pypdf` fallback |
| `tls_extract/extractors/html.py` | `trafilatura`, `markdownify`, and SPA hydration rescue (JSON-LD, `__NEXT_DATA__`, `__NUXT__`, `<noscript>`) |
| `tls_extract/extractors/__init__.py` | `ExtractedDocument`, Markdown hygiene, safe link resolution, data-URI image stripping |
