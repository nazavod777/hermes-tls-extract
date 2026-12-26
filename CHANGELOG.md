# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Added

- **Hermes Agent v2 backend plugin (`tls-extract`):** Native `kind: backend` plugin manifest (`plugin.yaml`), `register(ctx)` entrypoint with unload cleanup and lazy public exports, zero private Hermes imports, `plugins.isolation: host` compatibility, ref-counted slot swapping, and cross-loop cleanup.
- **Standalone CLI & Python API:** Shared CLI (`fetch`, `doctor`, `profiles`, `setup`, `bench`) exposed via `hermes-tls-extract`, `python -m tls_extract`, and in-process `hermes tls-extract`, plus typed sync/async Python API (`TlsExtractor`, `extract_url`, `extract_urls`, `extract_url_async`, `extract_urls_async`).
- **Browser TLS impersonation engine:** In-process `curl_cffi` transport exposing 49 browser targets with rolling aliases (`chrome`, `firefox`, `safari`, `edge`, `tor`, and deterministic per-host `random`), optional HTTP/3 negotiation on supported direct connections, coherent Client Hints and navigation headers, and an optional external `curl-impersonate` binary adapter.
- **Async scheduler & adaptive failover:** Per-event-loop pooled `AsyncSession` instances, global (`max_concurrency=8`) and per-host (`max_per_host=2`) limits with polite jitter, single-flight deduplication, in-memory conditional `ETag` / `Last-Modified` cache (`304 Not Modified`), profile escalation across `escalation_profiles`, direct-first failover to `fallback_proxy` on the final retry attempt, and ordered glob/IDN `domain_rules`.
- **Security & privacy controls:** Per-hop SSRF validation (`allow_redirects=False`, POSIX `inet_aton` normalization, embedded-IPv4 IPv6/NAT64 checks), direct-mode DNS pinning via libcurl `RESOLVE`, cross-origin sensitive header stripping, fresh per-attempt `_ScopedCookieJar` isolation, ambient MITM proxy/CA sanitization (`sanitize_env_for_external`), bounded body limits (`5 MiB` HTML / `15 MiB` PDF) with early binary abort, `0600` POSIX permissions for secret-bearing standalone YAML writes, and credential/secret redaction across logs, errors, and JSON summaries.
- **Multi-stage extraction pipeline:** Optional pre-fetch GitHub blob-to-raw fast-path rewrite, PDF extraction (`pypdf` with optional `pymupdf` via `[fast-pdf]`), structured format extraction (`JSON`, `YAML`, `XML`, `RSS`/`Atom`, `Markdown`, plaintext) with deterministic `charset` decoding, and 3-phase HTML extraction (`markupever` HTML5 tree, `trafilatura`, `lxml` + `markdownify`, and SPA hydration rescue for JSON-LD, `__NEXT_DATA__`, `__NUXT__`, OpenGraph, and `<noscript>`).
- **Honest fail-fast challenge classification:** Immediate classification of interactive `hard_challenge` pages (`HTTP <code> from origin: ... — use browser tool`) and `auth_wall` responses (`401`/`407`) without retrying or attempting CAPTCHA bypass, while keeping Akamai `403` `Access Denied` retryable as a `soft_block`.
- **Documentation, assets & CI:** Multilingual documentation (`README.md`, `README.ru.md`, `README.zh.md`), [`AGENTS.md`](AGENTS.md), [`docs/architecture.md`](docs/architecture.md), [`docs/configuration.md`](docs/configuration.md), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), 26 self-contained SVG assets, offline pytest/ruff test suite, opt-in live fingerprint suite, and cross-platform GitHub Actions CI matrix (Linux / macOS / Windows × Python 3.11 / 3.12 / 3.13).

[0.1.0]: https://github.com/nazavod777/hermes-tls-extract/releases/tag/v0.1.0
